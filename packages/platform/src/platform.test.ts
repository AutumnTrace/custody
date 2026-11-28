import { randomBytes } from 'node:crypto';
import { mkdtempSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { recordOf, signInEnvelope, testKey } from '@custody/envelope/testkit';
import { describe, expect, it } from 'vitest';
import { QuarantineReport, QuarantineReporter } from './kafka.ts';
import { checkTiming, TIMING } from './settings.ts';
import { ACLS, TOPICS, topicTypes } from './topology.ts';
import { TrustStore } from './trust-store.ts';
import { KeyWrapper, Pepper } from './vault.ts';

describe('KeyWrapper', () => {
  const wrapper = new KeyWrapper(randomBytes(32).toString('base64'));
  const dek = randomBytes(32);

  it('round-trips a data key', () => {
    expect(wrapper.unwrap(wrapper.wrap(dek, 'northwind', 's1'), 'northwind', 's1').equals(dek)).toBe(true);
  });

  it('binds a wrapped key to its tenant and subject', () => {
    const blob = wrapper.wrap(dek, 'northwind', 's1');
    expect(() => wrapper.unwrap(blob, 'northwind', 's2')).toThrow();
    expect(() => wrapper.unwrap(blob, 'contoso', 's1')).toThrow();
  });

  it('needs the same KEK', () => {
    const other = new KeyWrapper(randomBytes(32).toString('base64'));
    expect(() => other.unwrap(wrapper.wrap(dek, 't', 's'), 't', 's')).toThrow();
  });

  it('refuses a short KEK', () => {
    expect(() => new KeyWrapper(randomBytes(16).toString('base64'))).toThrow(/32 bytes/);
  });
});

describe('Pepper', () => {
  const pepper = new Pepper(randomBytes(32).toString('base64'));

  it('normalises emails before hashing', () => {
    expect(pepper.email('t', ' Dana@Example.TEST ').equals(pepper.email('t', 'dana@example.test'))).toBe(true);
  });

  it('separates tenants and purposes', () => {
    expect(pepper.email('a', 'x@y.z').equals(pepper.email('b', 'x@y.z'))).toBe(false);
    expect(pepper.ip('a', '1.2.3.4')).not.toBe(pepper.ip('b', '1.2.3.4'));
  });
});

describe('timing invariants', () => {
  it('hold for the shipped settings', () => {
    expect(() => checkTiming()).not.toThrow();
  });

  it('refuse a freshness window an honest slow delivery could miss', () => {
    expect(() => checkTiming({ ...TIMING, maxAgeMs: 30_000 })).toThrow(/deliveryTimeoutMs/);
  });

  it('refuse a dedupe window shorter than the freshness window', () => {
    expect(() => checkTiming({ ...TIMING, dedupeRetainMs: 60_000 })).toThrow(/dedupeRetainMs/);
  });
});

describe('QuarantineReporter.report', () => {
  it('records what was claimed and a hash, and fits its own schema', () => {
    const e = signInEnvelope(testKey('ingest', 'rogue'));
    const record = recordOf(e);
    const report = QuarantineReporter.report(record, { ok: false, reason: 'unknown-key', detail: 'no trusted key rogue', header: { kid: 'rogue', tenant: 'northwind' } }, 'detector');
    expect(QuarantineReport.safeParse(report).success).toBe(true);
    expect(report).toMatchObject({ reason: 'unknown-key', by: 'detector', claimed: { kid: 'rogue' }, size: record.value!.length });
    expect(report.sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it('keeps at most 16 KiB of the raw record', () => {
    const record = recordOf('x'.repeat(40_000));
    const report = QuarantineReporter.report(record, { ok: false, reason: 'malformed', detail: 'big', header: {} }, 'console');
    expect(Buffer.from(report.raw, 'base64').length).toBe(16 * 1024);
    expect(report.size).toBe(40_000);
  });
});

describe('topology', () => {
  it('uses broker append time on every enveloped topic', () => {
    for (const t of TOPICS.filter((t) => t.types.length > 0)) expect(t.config['message.timestamp.type']).toBe('LogAppendTime');
  });

  it("never caps a topic's batch size below the producer's", () => {
    // max.message.bytes limits a whole producer batch; the default batch.size is 1 MB.
    for (const t of TOPICS) expect(Number(t.config['max.message.bytes'] ?? 1_048_588)).toBeGreaterThanOrEqual(1_000_000);
  });

  it('maps each event type to exactly one topic', () => {
    const types = Object.values(topicTypes).flat();
    expect(new Set(types).size).toBe(types.length);
  });

  it('never lets one principal both produce and consume sign-ins', () => {
    for (const principal of new Set(ACLS.map((a) => a.principal))) {
      const ops = ACLS.filter((a) => a.principal === principal && a.resource.name === 'signin.events').flatMap((a) => a.operations);
      expect(ops.includes('Write') && ops.includes('Read')).toBe(false);
    }
  });

  it('gives ingest no access to detections, audit or quarantine', () => {
    const touched = ACLS.filter((a) => a.principal === 'svc-ingest' && a.resource.type === 'topic').map((a) => a.resource.name);
    expect(touched.sort()).toEqual(['control.erasures', 'signin.events']);
  });
});

describe('TrustStore', () => {
  const doc = (kid: string) => {
    const key = testKey('ingest', kid);
    return JSON.stringify({
      keys: [
        {
          kid,
          producer: 'ingest',
          types: ['signin.attempted'],
          publicKeyPem: key.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
          notBefore: '2026-01-01T00:00:00.000Z',
          revokedAt: null,
        },
      ],
    });
  };

  it('reloads a changed file and keeps the last good registry when an edit is broken', () => {
    const dir = mkdtempSync(join(tmpdir(), 'trust-'));
    const file = join(dir, 'trust.json');
    writeFileSync(file, doc('k1'));
    const errors: unknown[] = [];
    const store = new TrustStore(file, (e) => errors.push(e));
    try {
      expect(store.current.get('k1')).toBeDefined();

      writeFileSync(file, doc('k2'));
      utimesSync(file, new Date(), new Date(Date.now() + 5_000));
      expect(store.reload()).toBe(true);
      expect(store.current.get('k2')).toBeDefined();
      expect(store.current.get('k1')).toBeUndefined();

      writeFileSync(file, '{ "keys": [ broken');
      utimesSync(file, new Date(), new Date(Date.now() + 10_000));
      expect(store.reload()).toBe(false);
      expect(errors).toHaveLength(1);
      expect(store.current.get('k2')).toBeDefined();
    } finally {
      store.close();
    }
  });
});
