// Builders shared by the unit tests of every package. Not used at runtime.
import { generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { seal, sealingAad, signEnvelope, uuidv7 } from './crypto.ts';
import { recordKey, type DataByType, type Envelope, type EventType, type SignInPii, type Unsigned } from './schema.ts';
import { TrustRegistry } from './trust.ts';
import type { InboundRecord, VerifyPolicy } from './verify.ts';

export interface TestKey {
  kid: string;
  producer: string;
  privateKey: KeyObject;
  publicKey: KeyObject;
}

export function testKey(producer: string, kid = `${producer}-test`): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { kid, producer, privateKey, publicKey };
}

export function trustFor(
  entries: { key: TestKey; types: EventType[]; notBefore?: number; revokedAt?: number | null }[],
): TrustRegistry {
  return TrustRegistry.fromDocument({
    keys: entries.map(({ key, types, notBefore = 0, revokedAt = null }) => ({
      kid: key.kid,
      producer: key.producer,
      types,
      publicKeyPem: key.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      notBefore: new Date(notBefore).toISOString(),
      revokedAt: revokedAt === null ? null : new Date(revokedAt).toISOString(),
    })),
  });
}

export const policy: VerifyPolicy = {
  maxAgeMs: 120_000,
  maxFutureMs: 5_000,
  topicTypes: {
    'signin.events': ['signin.attempted'],
    detections: ['detection.raised'],
    'control.erasures': ['subject.erased'],
    'audit.access': ['pii.revealed'],
  },
};

export const T0 = Date.parse('2026-11-28T10:00:00.000Z');

export const samplePii: SignInPii = { email: 'dana@example.test', ip: '203.0.113.7', userAgent: 'Mozilla/5.0 (test)' };

export function signInData(overrides: Partial<DataByType['signin.attempted']> = {}): DataByType['signin.attempted'] {
  return {
    outcome: 'failure',
    method: 'password',
    failure: 'bad-password',
    ipToken: 'AAAAAAAAAAAAAAAAAAAAAA',
    geo: { country: 'RO', city: 'Bucharest', lat: 44.43, lon: 26.1 },
    ...overrides,
  };
}

export function signInEnvelope(
  key: TestKey,
  opts: { at?: number; tenant?: string; subject?: string; data?: Partial<DataByType['signin.attempted']>; dek?: Buffer } = {},
): Envelope<'signin.attempted'> {
  const at = opts.at ?? T0;
  const header = { id: uuidv7(at), type: 'signin.attempted' as const, tenant: opts.tenant ?? 'northwind', subject: opts.subject ?? uuidv7(at - 86_400_000) };
  const unsigned: Unsigned<'signin.attempted'> = {
    v: 1,
    ...header,
    producer: key.producer,
    kid: key.kid,
    ts: new Date(at).toISOString(),
    data: signInData(opts.data),
    sealed: seal(samplePii, opts.dek ?? randomBytes(32), sealingAad(header)),
  };
  return signEnvelope(unsigned, key.privateKey);
}

export function envelopeOf<T extends EventType>(
  key: TestKey,
  type: T,
  data: DataByType[T],
  opts: { at?: number; tenant?: string; subject?: string } = {},
): Envelope<T> {
  const at = opts.at ?? T0;
  return signEnvelope(
    {
      v: 1,
      id: uuidv7(at),
      type,
      tenant: opts.tenant ?? 'northwind',
      subject: opts.subject ?? uuidv7(at - 86_400_000),
      producer: key.producer,
      kid: key.kid,
      ts: new Date(at).toISOString(),
      data,
      sealed: null,
    },
    key.privateKey,
  );
}

let offset = 0;
export function recordOf(envelope: unknown, opts: Partial<InboundRecord> = {}): InboundRecord {
  const e = envelope as Envelope;
  return {
    topic: 'signin.events',
    partition: 0,
    offset: String(offset++),
    key: typeof e === 'object' && e && 'tenant' in e ? recordKey(e) : null,
    value: Buffer.from(typeof envelope === 'string' ? envelope : JSON.stringify(envelope)),
    appendTime: Date.parse(e?.ts ?? new Date(T0).toISOString()) + 15,
    ...opts,
  };
}
