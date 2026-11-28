import { Inject, Injectable, Logger, type BeforeApplicationShutdown, type OnApplicationBootstrap } from '@nestjs/common';
import { uuidv7, type DataByType, type EventType } from '@custody/envelope';
import { EnvelopeProducer, PG_POOL, TOPIC } from '@custody/platform';
import type pg from 'pg';

const topicFor: Partial<Record<EventType, string>> = {
  'subject.erased': TOPIC.erasures,
  'pii.revealed': TOPIC.audit,
};

/** Queues an event inside the caller's transaction. */
export async function enqueue<T extends EventType>(
  client: pg.PoolClient,
  draft: { type: T; tenant: string; subject: string; data: DataByType[T] },
): Promise<void> {
  if (!topicFor[draft.type]) throw new Error(`the console does not publish ${draft.type}`);
  await client.query('insert into console.outbox (type, tenant, subject, data) values ($1, $2, $3, $4)', [
    draft.type,
    draft.tenant,
    draft.subject,
    JSON.stringify(draft.data),
  ]);
  await client.query("select pg_notify('custody_outbox', '')");
}

/**
 * Publishes outbox rows in id order. Rows are locked with SKIP LOCKED, so
 * several console instances can run a relay without publishing a row twice
 * at the same time; a row is deleted only after Kafka acknowledged it.
 *
 * Each publish signs a new envelope (new id, current time). A relay that
 * crashes between the ack and the delete publishes the row again under a
 * different envelope id: consumers accept both, and the business keys
 * (tenant+subject for erasures, auditId for reveals) collapse them.
 */
@Injectable()
export class OutboxRelay implements OnApplicationBootstrap, BeforeApplicationShutdown {
  private readonly log = new Logger(OutboxRelay.name);
  private timer: NodeJS.Timeout | undefined;
  private listener: pg.PoolClient | undefined;
  private running = false;
  private again = false;
  private stopped = false;

  constructor(
    @Inject(PG_POOL) private readonly pool: pg.Pool,
    private readonly producer: EnvelopeProducer,
  ) {}

  async onApplicationBootstrap() {
    this.listener = await this.pool.connect();
    this.listener.on('notification', () => void this.drain());
    await this.listener.query('listen custody_outbox');
    this.log.log('relay listening');
    // Polling as well as LISTEN: a notification sent while nobody listened is gone.
    this.timer = setInterval(() => void this.drain(), 1000);
    await this.drain();
  }

  async beforeApplicationShutdown() {
    this.stopped = true;
    clearInterval(this.timer);
    this.listener?.release();
  }

  async drain(): Promise<number> {
    if (this.stopped) return 0;
    if (this.running) {
      this.again = true;
      return 0;
    }
    this.running = true;
    let total = 0;
    try {
      do {
        this.again = false;
        total += await this.publishBatch();
      } while (this.again);
    } catch (err) {
      this.log.warn(`outbox publish failed, will retry: ${(err as Error).message}`);
    } finally {
      this.running = false;
    }
    return total;
  }

  private async publishBatch(): Promise<number> {
    const client = await this.pool.connect();
    try {
      await client.query('begin');
      const { rows } = await client.query<{ id: string; type: EventType; tenant: string; subject: string; data: never }>(
        'select id, type, tenant, subject, data from console.outbox order by id limit 100 for update skip locked',
      );
      if (rows.length === 0) {
        await client.query('commit');
        return 0;
      }
      const byTopic = new Map<string, ReturnType<EnvelopeProducer['sign']>[]>();
      for (const r of rows) {
        const topic = topicFor[r.type]!;
        const envelope = this.producer.sign({ id: uuidv7(), type: r.type, tenant: r.tenant, subject: r.subject, data: r.data });
        byTopic.set(topic, [...(byTopic.get(topic) ?? []), envelope]);
      }
      for (const [topic, envelopes] of byTopic) await this.producer.send(topic, envelopes);
      await client.query('delete from console.outbox where id = any($1::bigint[])', [rows.map((r) => r.id)]);
      await client.query('commit');
      return rows.length;
    } catch (err) {
      await client.query('rollback').catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }
}
