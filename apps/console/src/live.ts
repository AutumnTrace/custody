import { Inject, Injectable, Logger, type BeforeApplicationShutdown, type OnApplicationBootstrap } from '@nestjs/common';
import { KafkaJS } from '@confluentinc/kafka-javascript';
import { connectInTurn, GROUP, KAFKA, PG_POOL, TOPIC } from '@custody/platform';
import type pg from 'pg';
import { Subject } from 'rxjs';
import { Projector, type LiveItem } from './projector.ts';

/**
 * Committed read-model changes, from Postgres LISTEN. Every console instance
 * listens, so every SSE client gets every change for its tenant, whichever
 * instance projected it.
 */
@Injectable()
export class LiveFeed implements OnApplicationBootstrap, BeforeApplicationShutdown {
  private readonly log = new Logger(LiveFeed.name);
  readonly items = new Subject<LiveItem>();
  private client: pg.PoolClient | undefined;

  constructor(@Inject(PG_POOL) private readonly pool: pg.Pool) {}

  async onApplicationBootstrap() {
    this.client = await this.pool.connect();
    this.client.on('notification', (n) => {
      if (n.channel !== 'custody_live' || !n.payload) return;
      try {
        for (const item of JSON.parse(n.payload) as LiveItem[]) this.items.next(item);
      } catch (err) {
        this.log.warn(`bad live payload: ${(err as Error).message}`);
      }
    });
    await this.client.query('listen custody_live');
    this.log.log('listening for committed changes');
  }

  async beforeApplicationShutdown() {
    this.items.complete();
    this.client?.release();
  }
}

export interface PartitionView {
  partition: number;
  end: number;
  detector: { committed: number | null; lag: number | null; owner: string | null };
  projector: { committed: number | null; lag: number | null };
}

export interface PipelineView {
  at: string;
  topic: string;
  partitions: PartitionView[];
  members: { id: string; clientId: string; host: string; partitions: number[] }[];
  /** Records per second appended to the sign-in topic, and processed by the detector group, over the last samples. */
  rates: { at: string; appended: number; detected: number }[];
}

/**
 * Samples the sign-in topic's end offsets and both consumer groups' committed
 * offsets every two seconds. Needs Describe on the detector group, which is
 * all the console's ACLs allow it there.
 */
@Injectable()
export class PipelineSampler implements OnApplicationBootstrap, BeforeApplicationShutdown {
  private readonly log = new Logger(PipelineSampler.name);
  private readonly admin: KafkaJS.Admin;
  private timer: NodeJS.Timeout | undefined;
  private last: PipelineView | null = null;
  private readonly history: { at: number; end: number; detector: number }[] = [];

  private sampling = false;
  private stopped = false;

  constructor(
    @Inject(KAFKA) kafka: KafkaJS.Kafka,
    private readonly projector: Projector,
  ) {
    this.admin = kafka.admin();
  }

  /**
   * Not awaited by start-up, and only begins once the console's own consumer
   * owns partitions, i.e. once the group coordinator has loaded. In CI, admin
   * group requests fired in parallel while the coordinator was still loading
   * crashed the process (SIGSEGV in the native client) in some runs, so the
   * sampler also makes its requests one at a time.
   */
  onApplicationBootstrap() {
    const begin = async () => {
      while (!this.stopped && Object.values(this.projector.worker.owned()).every((ps) => ps.length === 0)) {
        await new Promise((r) => setTimeout(r, 500));
      }
      if (this.stopped) return;
      await connectInTurn(() => this.admin.connect());
      this.log.log('admin client connected');
      await this.sample();
      this.timer = setInterval(() => void this.sample(), 2000);
    };
    void begin().catch((err: Error) => this.log.warn(`pipeline sampler could not start: ${err.message}`));
  }

  async beforeApplicationShutdown() {
    this.stopped = true;
    clearInterval(this.timer);
    await this.admin.disconnect().catch(() => {});
  }

  view(): PipelineView | null {
    return this.last;
  }

  private async sample(): Promise<void> {
    if (this.sampling) return;
    this.sampling = true;
    try {
      const topic = TOPIC.signins;
      const ends = await this.admin.fetchTopicOffsets(topic, { timeout: 5_000, isolationLevel: KafkaJS.IsolationLevel.READ_UNCOMMITTED });
      const detector = await this.admin.fetchOffsets({ groupId: GROUP.detector, topics: [topic], timeout: 5_000 });
      const projector = await this.admin.fetchOffsets({ groupId: GROUP.consoleProjector, topics: [topic], timeout: 5_000 });
      const groups = await this.admin.describeGroups([GROUP.detector], { timeout: 5_000 });
      const committed = (rows: typeof detector) =>
        new Map((rows[0]?.partitions ?? []).map((p) => [p.partition, Number(p.offset) >= 0 ? Number(p.offset) : null]));
      const det = committed(detector);
      const proj = committed(projector);
      const members = (groups.groups[0]?.members ?? []).map((m) => ({
        id: m.memberId,
        clientId: m.clientId,
        host: m.clientHost,
        partitions: (m.assignment?.topicPartitions ?? []).filter((tp) => tp.topic === topic).map((tp) => tp.partition).sort((a, b) => a - b),
      }));
      const owner = new Map(members.flatMap((m) => m.partitions.map((p) => [p, m.clientId] as const)));
      const partitions = ends
        .map((e) => {
          const end = Number(e.high);
          const d = det.get(e.partition) ?? null;
          const p = proj.get(e.partition) ?? null;
          return {
            partition: e.partition,
            end,
            detector: { committed: d, lag: d === null ? null : Math.max(0, end - d), owner: owner.get(e.partition) ?? null },
            projector: { committed: p, lag: p === null ? null : Math.max(0, end - p) },
          };
        })
        .sort((a, b) => a.partition - b.partition);

      const now = Date.now();
      this.history.push({
        at: now,
        end: partitions.reduce((n, p) => n + p.end, 0),
        detector: partitions.reduce((n, p) => n + (p.detector.committed ?? 0), 0),
      });
      if (this.history.length > 61) this.history.shift();
      const rates = this.history.slice(1).map((h, i) => {
        const prev = this.history[i]!;
        const s = (h.at - prev.at) / 1000;
        return { at: new Date(h.at).toISOString(), appended: Math.round((h.end - prev.end) / s), detected: Math.round((h.detector - prev.detector) / s) };
      });
      this.last = { at: new Date(now).toISOString(), topic, partitions, members, rates };
    } catch (err) {
      this.log.warn(`pipeline sample failed: ${(err as Error).message}`);
    } finally {
      this.sampling = false;
    }
  }
}
