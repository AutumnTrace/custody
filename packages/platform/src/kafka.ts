import { createHash, createPrivateKey, type KeyObject } from 'node:crypto';
import { KafkaJS } from '@confluentinc/kafka-javascript';
import {
  recordKey,
  signEnvelope,
  verifyRecord,
  type DataByType,
  type Envelope,
  type EventType,
  type InboundRecord,
  type Sealed,
  type TrustRegistry,
  type Verdict,
  type WindowedDedupe,
} from '@custody/envelope';
import { Logger } from '@nestjs/common';
import { z } from 'zod';
import { connectInTurn } from './kafka-client.ts';
import type { Metrics } from './metrics.ts';
import { TIMING, verifyPolicy, type SigningSecret } from './settings.ts';
import { TOPIC } from './topology.ts';

const CODE = { assign: -175, revoke: -174, queueFull: -184 } as const;

// ------------------------------------------------------------------ producing

export interface EnvelopeDraft<T extends EventType> {
  id: string;
  type: T;
  tenant: string;
  subject: string;
  ts?: string;
  data: DataByType[T];
  sealed?: Sealed | null;
}

/**
 * Signs envelopes with this service's key and produces them. Idempotent
 * producer with acks=all, so broker-side retries can't duplicate or reorder
 * a partition. A record that can't be delivered within deliveryTimeoutMs
 * fails the send instead of arriving late (see TIMING).
 */
export class EnvelopeProducer {
  readonly producer: KafkaJS.Producer;
  readonly producerName: string;
  private readonly kid: string;
  private readonly key: KeyObject;
  private readonly metrics: Metrics;

  constructor(kafka: KafkaJS.Kafka, producerName: string, signing: SigningSecret, metrics: Metrics) {
    this.producerName = producerName;
    this.kid = signing.kid;
    this.key = createPrivateKey(signing.privateKeyPem);
    this.metrics = metrics;
    this.producer = kafka.producer({
      'enable.idempotence': true,
      acks: -1,
      'linger.ms': 5,
      'compression.type': 'lz4',
      'message.timeout.ms': TIMING.deliveryTimeoutMs,
      'queue.buffering.max.messages': 200_000,
    } as KafkaJS.ProducerConstructorConfig);
  }

  async connect(): Promise<void> {
    const log = new Logger('EnvelopeProducer');
    log.log('connecting');
    await connectInTurn(() => this.producer.connect());
    log.log('connected');
  }

  disconnect(): Promise<void> {
    return this.producer.disconnect();
  }

  sign<T extends EventType>(draft: EnvelopeDraft<T>): Envelope<T> {
    return signEnvelope(
      {
        v: 1,
        id: draft.id,
        type: draft.type,
        tenant: draft.tenant,
        subject: draft.subject,
        producer: this.producerName,
        kid: this.kid,
        ts: draft.ts ?? new Date().toISOString(),
        data: draft.data,
        sealed: draft.sealed ?? null,
      },
      this.key,
    );
  }

  /** Resolves once the broker has acknowledged every record. */
  async send(topic: string, envelopes: Envelope[]): Promise<void> {
    if (envelopes.length === 0) return;
    await this.producer.send({
      topic,
      messages: envelopes.map((e) => ({ key: recordKey(e), value: JSON.stringify(e) })),
    });
    for (const e of envelopes) this.metrics.produced.inc({ topic, type: e.type });
  }
}

export const isQueueFull = (err: unknown) => (err as { code?: number })?.code === CODE.queueFull;

// ------------------------------------------------------------------ quarantine

export const QuarantineReport = z.strictObject({
  v: z.literal(1),
  reason: z.string().max(32),
  detail: z.string().max(500),
  by: z.string().max(32),
  at: z.string(),
  source: z.strictObject({
    topic: z.string().max(249),
    partition: z.number().int().min(0),
    offset: z.string().regex(/^\d+$/),
    appendTime: z.string(),
    key: z.string().max(512).nullable(),
  }),
  /** Unauthenticated: whatever the record claimed to be. */
  claimed: z.record(z.string(), z.string().max(64)),
  sha256: z.string().length(64),
  size: z.number().int().min(0),
  /** The first 16 KiB of the record, base64. */
  raw: z.string().max(22_000),
});
export type QuarantineReport = z.infer<typeof QuarantineReport>;

/** Writes rejected records, with the verdict, to the quarantine topic. */
export class QuarantineReporter {
  private readonly producer: KafkaJS.Producer;
  private readonly by: string;

  constructor(producer: KafkaJS.Producer, by: string) {
    this.producer = producer;
    this.by = by;
  }

  static report(record: InboundRecord, verdict: Extract<Verdict, { ok: false }>, by: string): QuarantineReport {
    const raw = record.value ?? Buffer.alloc(0);
    return {
      v: 1,
      reason: verdict.reason,
      detail: verdict.detail.slice(0, 500),
      by,
      at: new Date().toISOString(),
      source: {
        topic: record.topic,
        partition: record.partition,
        offset: record.offset,
        appendTime: new Date(record.appendTime).toISOString(),
        key: record.key === null ? null : record.key.toString().slice(0, 512),
      },
      claimed: verdict.header as Record<string, string>,
      sha256: createHash('sha256').update(raw).digest('hex'),
      size: raw.length,
      raw: raw.subarray(0, 16 * 1024).toString('base64'),
    };
  }

  async send(items: { record: InboundRecord; verdict: Extract<Verdict, { ok: false }> }[]): Promise<void> {
    if (items.length === 0) return;
    await this.producer.send({
      topic: TOPIC.quarantine,
      messages: items.map(({ record, verdict }) => ({
        key: `${record.topic}:${record.partition}`,
        value: JSON.stringify(QuarantineReporter.report(record, verdict, this.by)),
      })),
    });
  }
}

// ------------------------------------------------------------------ consuming

export interface Accepted {
  envelope: Envelope;
  record: InboundRecord;
}

export interface BatchContext {
  topic: string;
  partition: number;
  /** Envelopes that passed verification, redeliveries excluded. */
  accepted: Accepted[];
  /** Raw records, for topics that don't carry envelopes (quarantine). */
  records: InboundRecord[];
}

export interface WorkerOptions {
  groupId: string;
  topics: string[];
  fromBeginning: boolean;
  /** Topics whose records are passed through raw instead of being verified. */
  rawTopics?: string[];
  trust: () => TrustRegistry;
  dedupe: WindowedDedupe | null;
  /** Where rejected records are reported. null: count them, report nothing (no write ACL). */
  quarantine: QuarantineReporter | null;
  handle: (batch: BatchContext) => Promise<void>;
  onAssign?: (partitions: { topic: string; partition: number }[]) => void;
  onRevoke?: (partitions: { topic: string; partition: number }[]) => void;
  batchSize?: number;
  concurrency?: number;
}

/**
 * A consumer-group member that verifies every record before the handler sees
 * it. Offsets are resolved only after the handler and the quarantine writes
 * for a batch succeed, so a crash means redelivery, never a skipped record:
 * handlers must be idempotent, and redeliveries are flagged (and dropped
 * from `accepted`) by the dedupe store.
 */
export class VerifiedWorker {
  readonly consumer: KafkaJS.Consumer;
  private readonly options: WorkerOptions;
  private readonly metrics: Metrics;
  private readonly assignment = new Map<string, Set<number>>();

  constructor(kafka: KafkaJS.Kafka, options: WorkerOptions, metrics: Metrics) {
    this.options = options;
    this.metrics = metrics;
    this.consumer = kafka.consumer({
      kafkaJS: {
        groupId: options.groupId,
        fromBeginning: options.fromBeginning,
        autoCommit: true,
        autoCommitInterval: 1000,
      },
      'js.consumer.max.batch.size': options.batchSize ?? 500,
      'partition.assignment.strategy': 'cooperative-sticky',
      rebalance_cb: (err: { code: number }, assignment: { topic: string; partition: number }[]) => this.rebalanced(err.code, assignment),
    } as KafkaJS.ConsumerConstructorConfig);
  }

  /** Partitions this instance currently owns, by topic. */
  owned(): Record<string, number[]> {
    return Object.fromEntries([...this.assignment].map(([t, p]) => [t, [...p].sort((a, b) => a - b)]));
  }

  async start(): Promise<void> {
    const { topics, rawTopics = [], groupId } = this.options;
    const log = new Logger(`VerifiedWorker ${groupId}`);
    log.log('connecting');
    await connectInTurn(() => this.consumer.connect());
    log.log(`connected; subscribing to ${topics.join(', ')}`);
    await this.consumer.subscribe({ topics });
    log.log('subscribed; starting');
    await this.consumer.run({
      partitionsConsumedConcurrently: this.options.concurrency ?? 4,
      eachBatch: async ({ batch }) => {
        const records: InboundRecord[] = batch.messages.map((m) => ({
          topic: batch.topic,
          partition: batch.partition,
          offset: m.offset,
          key: m.key ?? null,
          value: m.value ?? null,
          appendTime: Number(m.timestamp),
        }));
        if (rawTopics.includes(batch.topic)) {
          await this.options.handle({ topic: batch.topic, partition: batch.partition, accepted: [], records });
          this.metrics.records.inc({ topic: batch.topic, outcome: 'accepted' }, records.length);
          return;
        }
        const accepted: Accepted[] = [];
        const rejected: { record: InboundRecord; verdict: Extract<Verdict, { ok: false }> }[] = [];
        const trust = this.options.trust();
        for (const record of records) {
          const verdict = verifyRecord(record, { trust, policy: verifyPolicy, dedupe: this.options.dedupe ?? undefined });
          if (verdict.ok) {
            if (verdict.redelivery) this.metrics.records.inc({ topic: batch.topic, outcome: 'redelivery' });
            else accepted.push({ envelope: verdict.envelope, record });
          } else {
            rejected.push({ record, verdict });
            this.metrics.rejections.inc({ reason: verdict.reason });
          }
        }
        await Promise.all([this.options.handle({ topic: batch.topic, partition: batch.partition, accepted, records }), this.options.quarantine?.send(rejected)]);
        const now = Date.now();
        for (const r of records) this.metrics.lagMs.observe({ topic: batch.topic }, Math.max(0, now - r.appendTime));
        this.metrics.records.inc({ topic: batch.topic, outcome: 'accepted' }, accepted.length);
        this.metrics.records.inc({ topic: batch.topic, outcome: 'rejected' }, rejected.length);
      },
    });
    log.log('running');
  }

  async stop(): Promise<void> {
    await this.consumer.disconnect();
  }

  private rebalanced(code: number, partitions: { topic: string; partition: number }[]): void {
    if (code === CODE.assign) {
      for (const { topic, partition } of partitions) {
        if (!this.assignment.has(topic)) this.assignment.set(topic, new Set());
        this.assignment.get(topic)!.add(partition);
      }
      this.options.onAssign?.(partitions);
    } else if (code === CODE.revoke) {
      const byTopic = new Map<string, number[]>();
      for (const { topic, partition } of partitions) {
        this.assignment.get(topic)?.delete(partition);
        byTopic.set(topic, [...(byTopic.get(topic) ?? []), partition]);
      }
      for (const [topic, ps] of byTopic) this.options.dedupe?.forget(topic, ps);
      this.options.onRevoke?.(partitions);
    }
    for (const topic of this.options.topics) this.metrics.assigned.set({ topic }, this.assignment.get(topic)?.size ?? 0);
  }
}
