import { verifySignature } from './crypto.ts';
import { EnvelopeHeader, dataSchemas, recordKey, sealedSchemas, type Envelope, type EventType } from './schema.ts';
import type { TrustRegistry } from './trust.ts';

/** A Kafka record as the verifier needs it. `appendTime` is the broker's LogAppendTime. */
export interface InboundRecord {
  topic: string;
  partition: number;
  offset: string;
  key: Buffer | string | null;
  value: Buffer | null;
  appendTime: number;
}

export interface VerifyPolicy {
  /** Oldest an event may be when the broker appends it. */
  maxAgeMs: number;
  /** How far ahead of the broker's clock a producer's clock may run. */
  maxFutureMs: number;
  /** Which event types each topic may carry. Topics not listed carry nothing. */
  topicTypes: Readonly<Record<string, readonly EventType[]>>;
  maxBytes?: number;
}

export type Coordinates = Pick<InboundRecord, 'topic' | 'partition' | 'offset'>;

export interface DedupeStore {
  /**
   * `redelivery`: this exact record again (a consumer restart or rebalance).
   * `replay`: the same event id in a different record, i.e. someone wrote it again.
   */
  check(id: string, at: Coordinates, appendTime: number): 'new' | 'redelivery' | 'replay';
}

export const REJECTIONS = [
  'malformed',
  'unknown-key',
  'bad-signature',
  'producer-mismatch',
  'key-not-yet-valid',
  'revoked-key',
  'type-not-allowed',
  'wrong-topic',
  'key-mismatch',
  'schema',
  'stale',
  'future',
  'replay',
] as const;
export type Rejection = (typeof REJECTIONS)[number];

export type RecordHeader = Partial<Pick<Envelope, 'id' | 'type' | 'tenant' | 'producer' | 'kid'>>;

export type Verdict =
  | { ok: true; envelope: Envelope; redelivery: boolean }
  | { ok: false; reason: Rejection; detail: string; header: RecordHeader };

const reject = (reason: Rejection, detail: string, header: RecordHeader = {}): Verdict => ({ ok: false, reason, detail, header });

/**
 * Decides whether a record can be acted on. The checks run in a fixed order:
 *
 *  1. Size and outer shape, without looking inside `data`.
 *  2. Key lookup and Ed25519 signature: nothing below runs on unauthenticated input.
 *  3. The trust registry: the key's producer, its validity window, and which
 *     event types it may sign, all judged against the broker's append time.
 *  4. Routing: the topic may carry this type, and the record key is the
 *     envelope's tenant:subject (so replays land on the original's partition).
 *  5. Payload schemas, now that we know who wrote them.
 *  6. Freshness: producer time against broker append time.
 *  7. Replay, last, so only fully valid events are ever remembered.
 *
 * Freshness compares two timestamps fixed when the record was written, never
 * the consumer's clock, so a consumer catching up on hours of lag (or
 * rebuilding from offset 0) accepts the same records it would have live.
 */
export function verifyRecord(
  record: InboundRecord,
  ctx: { trust: TrustRegistry; policy: VerifyPolicy; dedupe?: DedupeStore },
): Verdict {
  const { trust, policy } = ctx;
  const maxBytes = policy.maxBytes ?? 64 * 1024;

  if (record.value === null || record.value.length === 0) return reject('malformed', 'empty record');
  if (record.value.length > maxBytes) return reject('malformed', `record is ${record.value.length} bytes, limit ${maxBytes}`);

  let parsed: unknown;
  try {
    parsed = JSON.parse(record.value.toString('utf8'));
  } catch {
    return reject('malformed', 'not JSON');
  }
  const outer = EnvelopeHeader.safeParse(parsed);
  if (!outer.success) {
    const issue = outer.error.issues[0];
    return reject('malformed', `${issue?.path.join('.') || 'envelope'}: ${issue?.message}`, pickHeader(parsed));
  }
  const envelope = outer.data as Envelope;
  const header = { id: envelope.id, type: envelope.type, tenant: envelope.tenant, producer: envelope.producer, kid: envelope.kid };

  const key = trust.get(envelope.kid);
  if (!key) return reject('unknown-key', `no trusted key ${envelope.kid}`, header);
  if (!verifySignature(envelope, key.publicKey)) return reject('bad-signature', `signature does not verify under ${key.kid}`, header);

  if (envelope.producer !== key.producer) {
    return reject('producer-mismatch', `${key.kid} belongs to ${key.producer}, not ${envelope.producer}`, header);
  }
  if (record.appendTime < key.notBefore) return reject('key-not-yet-valid', `${key.kid} is valid from ${iso(key.notBefore)}`, header);
  if (key.revokedAt !== null && record.appendTime >= key.revokedAt) {
    return reject('revoked-key', `${key.kid} was revoked at ${iso(key.revokedAt)}`, header);
  }
  if (!key.types.has(envelope.type)) return reject('type-not-allowed', `${key.producer} may not emit ${envelope.type}`, header);

  const allowed = policy.topicTypes[record.topic] ?? [];
  if (!allowed.includes(envelope.type)) return reject('wrong-topic', `${envelope.type} does not belong on ${record.topic}`, header);
  const recordKeyText = record.key === null ? null : record.key.toString();
  if (recordKeyText !== recordKey(envelope)) {
    return reject('key-mismatch', `record key ${JSON.stringify(recordKeyText)} is not ${recordKey(envelope)}`, header);
  }

  const data = dataSchemas[envelope.type].safeParse(envelope.data);
  if (!data.success) {
    const issue = data.error.issues[0];
    return reject('schema', `data.${issue?.path.join('.')}: ${issue?.message}`, header);
  }
  const mustSeal = envelope.type in sealedSchemas;
  if (mustSeal !== (envelope.sealed !== null)) {
    return reject('schema', mustSeal ? `${envelope.type} must carry sealed fields` : `${envelope.type} must not carry sealed fields`, header);
  }

  const produced = Date.parse(envelope.ts);
  if (record.appendTime - produced > policy.maxAgeMs) {
    return reject('stale', `appended ${record.appendTime - produced} ms after it was produced (limit ${policy.maxAgeMs})`, header);
  }
  if (produced - record.appendTime > policy.maxFutureMs) {
    return reject('future', `produced ${produced - record.appendTime} ms ahead of the broker (limit ${policy.maxFutureMs})`, header);
  }

  const seen = ctx.dedupe?.check(envelope.id, record, record.appendTime) ?? 'new';
  if (seen === 'replay') return reject('replay', `event ${envelope.id} was already delivered in another record`, header);

  return { ok: true, envelope: { ...envelope, data: data.data } as Envelope, redelivery: seen === 'redelivery' };
}

function pickHeader(value: unknown): RecordHeader {
  if (typeof value !== 'object' || value === null) return {};
  const v = value as Record<string, unknown>;
  const out: Record<string, string> = {};
  for (const k of ['id', 'type', 'tenant', 'producer', 'kid'] as const) {
    if (typeof v[k] === 'string' && (v[k] as string).length <= 64) out[k] = v[k] as string;
  }
  return out;
}

const iso = (ms: number) => new Date(ms).toISOString();

/**
 * Remembers event ids for a window of broker time. It only has to cover the
 * freshness window: anything older than that is rejected as stale before the
 * dedupe store is asked, so ids can be forgotten once they age out.
 */
export class WindowedDedupe implements DedupeStore {
  private readonly seen = new Map<string, Coordinates & { appendTime: number }>();
  private newest = 0;

  private readonly retainMs: number;

  constructor(retainMs: number, policy?: Pick<VerifyPolicy, 'maxAgeMs' | 'maxFutureMs'>) {
    this.retainMs = retainMs;
    if (policy && retainMs < policy.maxAgeMs + policy.maxFutureMs) {
      throw new Error(`dedupe window ${retainMs} ms is shorter than the freshness window ${policy.maxAgeMs + policy.maxFutureMs} ms`);
    }
  }

  check(id: string, at: Coordinates, appendTime: number): 'new' | 'redelivery' | 'replay' {
    this.newest = Math.max(this.newest, appendTime);
    this.evict();
    const prior = this.seen.get(id);
    if (prior) {
      return prior.topic === at.topic && prior.partition === at.partition && prior.offset === at.offset ? 'redelivery' : 'replay';
    }
    this.seen.set(id, { topic: at.topic, partition: at.partition, offset: at.offset, appendTime });
    return 'new';
  }

  /** Called when partitions are revoked: their new owner starts its own window. */
  forget(topic: string, partitions: readonly number[]): void {
    const gone = new Set(partitions);
    for (const [id, at] of this.seen) if (at.topic === topic && gone.has(at.partition)) this.seen.delete(id);
  }

  get size(): number {
    return this.seen.size;
  }

  private evict(): void {
    // Map iteration is insertion order, and append times arrive nearly in
    // order, so expired ids sit at the front.
    const horizon = this.newest - this.retainMs;
    for (const [id, at] of this.seen) {
      if (at.appendTime >= horizon) break;
      this.seen.delete(id);
    }
  }
}
