import { Inject, Injectable, Logger, type BeforeApplicationShutdown, type OnApplicationBootstrap } from '@nestjs/common';
import type { KafkaJS } from '@confluentinc/kafka-javascript';
import { WindowedDedupe, type Envelope, type InboundRecord } from '@custody/envelope';
import {
  EnvelopeProducer,
  GROUP,
  KAFKA,
  Metrics,
  PG_POOL,
  QuarantineReport,
  QuarantineReporter,
  Readiness,
  TIMING,
  TOPIC,
  TrustStore,
  VerifiedWorker,
  verifyPolicy,
  type Accepted,
} from '@custody/platform';
import type pg from 'pg';

export type LiveItem =
  | { kind: 'event'; tenant: string; id: string; subject: string; outcome: string; method: string; failure: string | null; city: string; country: string; ts: string; partition: number; offset: string }
  | { kind: 'detection'; tenant: string; detectionId: string; subject: string; rule: string; severity: string; summary: string; at: string }
  | { kind: 'erasure'; tenant: string; subject: string; at: string }
  | { kind: 'audit'; tenant: string; actor: string; revealed: string; at: string }
  | { kind: 'quarantine'; tenant: string | null; reason: string; by: string; topic: string; partition: number; offset: string; at: string };

const iso = (ms: number) => new Date(ms).toISOString();

/**
 * Projects every topic into the console's read model. One transaction per
 * batch; the batch's offsets are resolved only after it commits, and every
 * insert is idempotent, so redelivery after a crash changes nothing.
 * Notifications for the live feed are sent inside the same transaction, and
 * Postgres delivers them only on commit: the feed never shows a row the API
 * can't return.
 */
@Injectable()
export class Projector implements OnApplicationBootstrap, BeforeApplicationShutdown {
  private readonly log = new Logger(Projector.name);
  readonly worker: VerifiedWorker;
  private readonly reporter: QuarantineReporter;

  constructor(
    @Inject(KAFKA) kafka: KafkaJS.Kafka,
    @Inject(PG_POOL) private readonly pool: pg.Pool,
    producer: EnvelopeProducer,
    trust: TrustStore,
    metrics: Metrics,
    readiness: Readiness,
  ) {
    this.reporter = new QuarantineReporter(producer.producer, 'console');
    const assigned = readiness.waitFor('projector');
    this.worker = new VerifiedWorker(
      kafka,
      {
        groupId: GROUP.consoleProjector,
        topics: [TOPIC.signins, TOPIC.detections, TOPIC.erasures, TOPIC.audit, TOPIC.quarantine],
        rawTopics: [TOPIC.quarantine],
        fromBeginning: true,
        trust: () => trust.current,
        dedupe: new WindowedDedupe(TIMING.dedupeRetainMs, verifyPolicy),
        quarantine: this.reporter,
        onAssign: () => assigned(),
        handle: (batch) => (batch.topic === TOPIC.quarantine ? this.projectQuarantine(batch.records) : this.project(batch.topic, batch.accepted)),
        batchSize: 1000,
      },
      metrics,
    );
  }

  async onApplicationBootstrap() {
    await this.worker.start();
  }

  async beforeApplicationShutdown() {
    await this.worker.stop();
  }

  private async project(topic: string, accepted: Accepted[]): Promise<void> {
    if (accepted.length === 0) return;
    await this.tx(async (c) => {
      const live: LiveItem[] = [];
      if (topic === TOPIC.signins) {
        const replays = await this.insertSignIns(c, accepted);
        if (replays.length) {
          await this.reporter.send(
            replays.map(({ record, prior }) => ({
              record,
              verdict: { ok: false as const, reason: 'replay' as const, detail: `event already projected from ${prior}`, header: {} },
            })),
          );
        }
        const replayed = new Set(replays.map((r) => r.record.offset));
        for (const { envelope: e, record } of accepted) {
          if (replayed.has(record.offset)) continue;
          const d = (e as Envelope<'signin.attempted'>).data;
          live.push({
            kind: 'event',
            tenant: e.tenant,
            id: e.id,
            subject: e.subject,
            outcome: d.outcome,
            method: d.method,
            failure: d.failure,
            city: d.geo.city,
            country: d.geo.country,
            ts: e.ts,
            partition: record.partition,
            offset: record.offset,
          });
        }
      } else if (topic === TOPIC.detections) {
        for (const { envelope, record } of accepted) {
          const e = envelope as Envelope<'detection.raised'>;
          const r = await c.query(
            `insert into console.detections (detection_id, event_id, tenant, subject, rule, severity, data, appended_at)
             values ($1, $2, $3, $4, $5, $6, $7, $8) on conflict (detection_id) do nothing`,
            [e.data.detectionId, e.id, e.tenant, e.subject, e.data.rule, e.data.severity, JSON.stringify(e.data), iso(record.appendTime)],
          );
          if (r.rowCount) {
            live.push({ kind: 'detection', tenant: e.tenant, detectionId: e.data.detectionId, subject: e.subject, rule: e.data.rule, severity: e.data.severity, summary: e.data.summary, at: iso(record.appendTime) });
          }
        }
      } else if (topic === TOPIC.erasures) {
        for (const { envelope, record } of accepted) {
          const e = envelope as Envelope<'subject.erased'>;
          await c.query(
            `insert into console.erasures (tenant, subject, requested_by, ticket, erased_at) values ($1, $2, $3, $4, $5)
             on conflict (tenant, subject) do nothing`,
            [e.tenant, e.subject, e.data.requestedBy, e.data.ticket, iso(record.appendTime)],
          );
          live.push({ kind: 'erasure', tenant: e.tenant, subject: e.subject, at: iso(record.appendTime) });
        }
      } else if (topic === TOPIC.audit) {
        for (const { envelope, record } of accepted) {
          const e = envelope as Envelope<'pii.revealed'>;
          const r = await c.query(
            `insert into console.audit (audit_id, tenant, subject, revealed, actor, role, reason, at) values ($1, $2, $3, $4, $5, $6, $7, $8)
             on conflict (audit_id) do nothing`,
            [e.data.auditId, e.tenant, e.subject, e.data.eventId, e.data.actor, e.data.role, e.data.reason, iso(record.appendTime)],
          );
          if (r.rowCount) live.push({ kind: 'audit', tenant: e.tenant, actor: e.data.actor, revealed: e.data.eventId, at: iso(record.appendTime) });
        }
      }
      await notify(c, live);
    });
  }

  /**
   * Bulk insert; an id that's already there from a different record is a
   * replay the in-memory window missed (e.g. after a restart).
   */
  private async insertSignIns(c: pg.PoolClient, accepted: Accepted[]): Promise<{ record: InboundRecord; prior: string }[]> {
    const col = <T>(f: (a: Accepted) => T) => accepted.map(f);
    const inserted = await c.query<{ id: string }>(
      `insert into console.events (id, tenant, subject, type, producer, kid, ts, appended_at, topic, partition, "offset", data, sealed)
       select * from unnest($1::uuid[], $2::text[], $3::uuid[], $4::text[], $5::text[], $6::text[], $7::timestamptz[], $8::timestamptz[],
                            $9::text[], $10::int[], $11::bigint[], $12::jsonb[], $13::jsonb[])
       on conflict (id) do nothing returning id`,
      [
        col((a) => a.envelope.id),
        col((a) => a.envelope.tenant),
        col((a) => a.envelope.subject),
        col((a) => a.envelope.type),
        col((a) => a.envelope.producer),
        col((a) => a.envelope.kid),
        col((a) => a.envelope.ts),
        col((a) => iso(a.record.appendTime)),
        col((a) => a.record.topic),
        col((a) => a.record.partition),
        col((a) => a.record.offset),
        col((a) => JSON.stringify(a.envelope.data)),
        col((a) => JSON.stringify(a.envelope.sealed)),
      ],
    );
    if (inserted.rowCount === accepted.length) return [];
    const fresh = new Set(inserted.rows.map((r) => r.id));
    const others = accepted.filter((a) => !fresh.has(a.envelope.id));
    const { rows } = await c.query<{ id: string; partition: number; offset: string }>(
      'select id, partition, "offset" from console.events where id = any($1::uuid[])',
      [others.map((a) => a.envelope.id)],
    );
    const at = new Map(rows.map((r) => [r.id, r]));
    return others
      .filter((a) => {
        const prior = at.get(a.envelope.id);
        return prior && (prior.partition !== a.record.partition || String(prior.offset) !== a.record.offset);
      })
      .map((a) => ({ record: a.record, prior: `${TOPIC.signins}/${at.get(a.envelope.id)!.partition}@${at.get(a.envelope.id)!.offset}` }));
  }

  private async projectQuarantine(records: InboundRecord[]): Promise<void> {
    const reports: QuarantineReport[] = [];
    for (const r of records) {
      try {
        const parsed = QuarantineReport.safeParse(JSON.parse(r.value?.toString('utf8') ?? ''));
        if (parsed.success) reports.push(parsed.data);
        else this.log.warn(`ignoring malformed quarantine report at ${r.partition}@${r.offset}`);
      } catch {
        this.log.warn(`ignoring non-JSON quarantine report at ${r.partition}@${r.offset}`);
      }
    }
    if (reports.length === 0) return;
    await this.tx(async (c) => {
      const live: LiveItem[] = [];
      for (const q of reports) {
        const r = await c.query<{ inserted: boolean }>(
          `insert into console.quarantine (topic, partition, "offset", reason, detail, claimed, sha256, size, seen_by, appended_at)
           values ($1, $2, $3, $4, $5, $6, $7, $8, array[$9], $10)
           on conflict (topic, partition, "offset") do update
             set seen_by = (select array_agg(distinct x order by x) from unnest(console.quarantine.seen_by || excluded.seen_by) x)
           returning (xmax = 0) as inserted`,
          [q.source.topic, q.source.partition, q.source.offset, q.reason, q.detail, JSON.stringify(q.claimed), q.sha256, q.size, q.by, q.source.appendTime],
        );
        if (r.rows[0]?.inserted) {
          live.push({ kind: 'quarantine', tenant: q.claimed.tenant ?? null, reason: q.reason, by: q.by, topic: q.source.topic, partition: q.source.partition, offset: q.source.offset, at: q.at });
        }
      }
      await notify(c, live);
    });
  }

  private async tx(fn: (c: pg.PoolClient) => Promise<void>): Promise<void> {
    const c = await this.pool.connect();
    try {
      await c.query('begin');
      await fn(c);
      await c.query('commit');
    } catch (err) {
      await c.query('rollback').catch(() => {});
      throw err;
    } finally {
      c.release();
    }
  }
}

/** NOTIFY payloads are capped at 8000 bytes, so items go in chunks. */
async function notify(c: pg.PoolClient, items: LiveItem[]): Promise<void> {
  let chunk: LiveItem[] = [];
  let size = 2;
  for (const item of items) {
    const n = JSON.stringify(item).length + 1;
    if (size + n > 7000 && chunk.length) {
      await c.query('select pg_notify($1, $2)', ['custody_live', JSON.stringify(chunk)]);
      chunk = [];
      size = 2;
    }
    chunk.push(item);
    size += n;
  }
  if (chunk.length) await c.query('select pg_notify($1, $2)', ['custody_live', JSON.stringify(chunk)]);
}
