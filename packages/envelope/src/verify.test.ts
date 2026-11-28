import { describe, expect, it } from 'vitest';
import { signEnvelope } from './crypto.ts';
import type { Envelope } from './schema.ts';
import { envelopeOf, policy, recordOf, signInEnvelope, T0, testKey, trustFor } from './testkit.ts';
import { verifyRecord, WindowedDedupe, type Rejection } from './verify.ts';

const ingest = testKey('ingest', 'ingest-k1');
const detector = testKey('detector', 'detector-k1');
const rotated = testKey('ingest', 'ingest-k0');
const future = testKey('ingest', 'ingest-k2');
const outsider = testKey('ingest', 'ingest-k1'); // same kid, different key: a forgery

const trust = trustFor([
  { key: ingest, types: ['signin.attempted'] },
  { key: detector, types: ['detection.raised'] },
  { key: rotated, types: ['signin.attempted'], revokedAt: T0 - 60_000 },
  { key: future, types: ['signin.attempted'], notBefore: T0 + 3_600_000 },
]);

const verify = (record: ReturnType<typeof recordOf>, dedupe = new WindowedDedupe(300_000, policy)) =>
  verifyRecord(record, { trust, policy, dedupe });

const expectRejected = (record: ReturnType<typeof recordOf>, reason: Rejection) => {
  const verdict = verify(record);
  expect(verdict.ok ? 'accepted' : verdict.reason).toBe(reason);
};

const resign = (e: Envelope, changes: Partial<Envelope>, key = ingest) => {
  const { sig: _sig, ...rest } = { ...e, ...changes };
  return signEnvelope(rest, key.privateKey);
};

describe('verifyRecord accepts', () => {
  it('a sign-in signed by ingest on its own topic', () => {
    const verdict = verify(recordOf(signInEnvelope(ingest)));
    expect(verdict).toMatchObject({ ok: true, redelivery: false });
  });

  it('the same record delivered twice, flagged as a redelivery', () => {
    const dedupe = new WindowedDedupe(300_000, policy);
    const record = recordOf(signInEnvelope(ingest));
    expect(verify(record, dedupe)).toMatchObject({ ok: true, redelivery: false });
    expect(verify(record, dedupe)).toMatchObject({ ok: true, redelivery: true });
  });

  it('an old record when its producer and broker times agree (catch-up after lag)', () => {
    // Appended a day ago, consumed now: freshness never looks at the consumer clock.
    const old = signInEnvelope(ingest, { at: T0 - 86_400_000 });
    expect(verify(recordOf(old)).ok).toBe(true);
  });

  it('a record signed by a since-revoked key if the broker appended it before revocation', () => {
    const e = signInEnvelope(rotated, { at: T0 - 120_000 });
    expect(verify(recordOf(e)).ok).toBe(true);
  });
});

describe('verifyRecord rejects', () => {
  it.each<[string, () => ReturnType<typeof recordOf>, Rejection]>([
    ['an empty record', () => recordOf('', { value: null }), 'malformed'],
    ['a record over the size limit', () => recordOf('x'.repeat(70_000)), 'malformed'],
    ['bytes that are not JSON', () => recordOf('{"v":1,'), 'malformed'],
    ['an envelope with an unknown field', () => recordOf({ ...signInEnvelope(ingest), extra: 1 }), 'malformed'],
    ['an envelope without a signature', () => recordOf({ ...signInEnvelope(ingest), sig: undefined }), 'malformed'],
    ['a signature from a key nobody trusts', () => recordOf(signInEnvelope(testKey('ingest', 'ingest-rogue'))), 'unknown-key'],
    ['a forgery that reuses a trusted kid', () => recordOf(signInEnvelope(outsider)), 'bad-signature'],
    [
      'a field changed after signing',
      () => {
        const e = signInEnvelope(ingest);
        return recordOf({ ...e, data: { ...e.data, outcome: 'success', failure: null } });
      },
      'bad-signature',
    ],
    ['a key used under another producer name', () => recordOf(resign(signInEnvelope(ingest), { producer: 'console' })), 'producer-mismatch'],
    ['a key before its validity window', () => recordOf(signInEnvelope(future)), 'key-not-yet-valid'],
    ['a revoked key, appended after revocation', () => recordOf(signInEnvelope(rotated)), 'revoked-key'],
    [
      'a producer signing a type it may not emit',
      () => recordOf(envelopeOf(ingest, 'detection.raised', detection()), { topic: 'detections' }),
      'type-not-allowed',
    ],
    [
      'a valid detection written to the sign-in topic',
      () => recordOf(envelopeOf(detector, 'detection.raised', detection())),
      'wrong-topic',
    ],
    ['a record keyed to another subject', () => recordOf(signInEnvelope(ingest), { key: 'northwind:someone-else' }), 'key-mismatch'],
    ['a record with no key', () => recordOf(signInEnvelope(ingest), { key: null }), 'key-mismatch'],
    [
      'a signed payload that breaks its schema',
      () => recordOf(resign(signInEnvelope(ingest), { data: { outcome: 'failure', failure: null } as never })),
      'schema',
    ],
    ['a sign-in without sealed fields', () => recordOf(resign(signInEnvelope(ingest), { sealed: null })), 'schema'],
    [
      'a record appended long after it was produced',
      () => {
        const e = signInEnvelope(ingest);
        return recordOf(e, { appendTime: T0 + 121_000 });
      },
      'stale',
    ],
    [
      'a producer clock far ahead of the broker',
      () => {
        const e = signInEnvelope(ingest);
        return recordOf(e, { appendTime: T0 - 6_000 });
      },
      'future',
    ],
  ])('%s', (_name, build, reason) => {
    expectRejected(build(), reason);
  });

  it('an event written again as a new record (replay), even byte for byte', () => {
    const dedupe = new WindowedDedupe(300_000, policy);
    const e = signInEnvelope(ingest);
    expect(verify(recordOf(e), dedupe).ok).toBe(true);
    const replay = verify(recordOf(e, { appendTime: T0 + 30_000 }), dedupe);
    expect(replay).toMatchObject({ ok: false, reason: 'replay' });
  });

  it('a replay after the dedupe window as stale, so forgetting ids is safe', () => {
    const dedupe = new WindowedDedupe(125_000, policy);
    const e = signInEnvelope(ingest);
    expect(verify(recordOf(e), dedupe).ok).toBe(true);
    // Push the window forward with other traffic, then replay the original.
    verify(recordOf(signInEnvelope(ingest, { at: T0 + 200_000 })), dedupe);
    const late = verify(recordOf(e, { appendTime: T0 + 200_000 }), dedupe);
    expect(late).toMatchObject({ ok: false, reason: 'stale' });
  });

  it('keeps what it could read of the header for the quarantine report', () => {
    const verdict = verify(recordOf(signInEnvelope(testKey('ingest', 'ingest-rogue'))));
    expect(verdict.ok).toBe(false);
    if (!verdict.ok) expect(verdict.header).toMatchObject({ kid: 'ingest-rogue', producer: 'ingest', type: 'signin.attempted' });
  });

  it('never remembers an id from a rejected record', () => {
    // A forged record must not make the genuine one look like a replay.
    const dedupe = new WindowedDedupe(300_000, policy);
    const genuine = signInEnvelope(ingest);
    const forged = { ...genuine, data: { ...genuine.data, city: 'Elsewhere' } };
    expect(verify(recordOf(forged), dedupe).ok).toBe(false);
    expect(verify(recordOf(genuine), dedupe).ok).toBe(true);
  });
});

describe('WindowedDedupe', () => {
  it('refuses a window shorter than the freshness window', () => {
    expect(() => new WindowedDedupe(60_000, policy)).toThrow(/shorter/);
  });

  it('forgets ids once broker time moves past the window', () => {
    const d = new WindowedDedupe(1_000);
    d.check('a', { topic: 't', partition: 0, offset: '1' }, 0);
    d.check('b', { topic: 't', partition: 0, offset: '2' }, 1_500);
    expect(d.size).toBe(1);
    expect(d.check('a', { topic: 't', partition: 0, offset: '9' }, 1_600)).toBe('new');
  });

  it('drops the ids of revoked partitions only', () => {
    const d = new WindowedDedupe(10_000);
    d.check('a', { topic: 't', partition: 0, offset: '1' }, 0);
    d.check('b', { topic: 't', partition: 1, offset: '1' }, 0);
    d.forget('t', [0]);
    expect(d.size).toBe(1);
    expect(d.check('b', { topic: 't', partition: 1, offset: '1' }, 1)).toBe('redelivery');
  });
});

function detection() {
  return {
    detectionId: '0190c3f0-0000-8000-8000-000000000001',
    rule: 'brute-force' as const,
    severity: 'high' as const,
    windowStart: new Date(T0 - 60_000).toISOString(),
    windowEnd: new Date(T0).toISOString(),
    evidence: ['0190c3f0-0000-7000-8000-000000000000'],
    summary: '6 failed sign-ins in 60 s',
    metrics: { failures: 6 },
  };
}
