import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { canonicalize } from './canonical.ts';
import { open, seal, sealingAad, signEnvelope, uuidv7, verifySignature } from './crypto.ts';
import type { Envelope } from './schema.ts';
import { samplePii, signInEnvelope, T0, testKey, trustFor } from './testkit.ts';
import { TrustRegistry } from './trust.ts';

describe('canonicalize', () => {
  it('sorts keys at every depth and drops whitespace', () => {
    expect(canonicalize({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: 'x' } })).toBe('{"a":{"c":"x","d":[3,{"y":2,"z":1}]},"b":1}');
  });

  it('orders keys by UTF-16 code units, as RFC 8785 does', () => {
    // U+00E9 (é) sorts after "z"; an astral character sorts by its surrogates.
    expect(canonicalize({ é: 1, z: 2, '😀': 3, a: 4 })).toBe('{"a":4,"z":2,"é":1,"😀":3}');
  });

  it('formats numbers the ECMAScript way', () => {
    expect(canonicalize([1.0, -0, 1e21, 0.1 + 0.2, 44.43])).toBe('[1,0,1e+21,0.30000000000000004,44.43]');
  });

  it.each([
    ['undefined property', { a: undefined }],
    ['NaN', { a: Number.NaN }],
    ['Infinity', [Infinity]],
    ['Date', { at: new Date(0) }],
    ['bigint', { n: 1n }],
    ['Map', new Map()],
  ])('rejects %s instead of changing it', (_name, value) => {
    expect(() => canonicalize(value)).toThrow();
  });
});

describe('signatures', () => {
  const key = testKey('ingest');

  it('verifies what was signed', () => {
    expect(verifySignature(signInEnvelope(key), key.publicKey)).toBe(true);
  });

  it('covers every field except sig', () => {
    const e = signInEnvelope(key);
    const tampered: Envelope[] = [
      { ...e, tenant: 'contoso' },
      { ...e, ts: new Date(T0 + 1).toISOString() },
      { ...e, data: { ...e.data, outcome: 'success', failure: null } },
      { ...e, sealed: { ...e.sealed!, ct: e.sealed!.ct.replace(/^./, (c) => (c === 'A' ? 'B' : 'A')) } },
      { ...e, kid: 'ingest-other' },
    ];
    for (const t of tampered) expect(verifySignature(t, key.publicKey)).toBe(false);
  });

  it('does not depend on property order', () => {
    const e = signInEnvelope(key);
    const reordered = Object.fromEntries(Object.entries(e).reverse()) as unknown as Envelope;
    expect(verifySignature(reordered, key.publicKey)).toBe(true);
  });

  it('rejects another key and truncated signatures', () => {
    const e = signInEnvelope(key);
    expect(verifySignature(e, testKey('ingest').publicKey)).toBe(false);
    expect(verifySignature({ ...e, sig: e.sig.slice(0, 40) }, key.publicKey)).toBe(false);
  });

  it('signs over a domain-separated input', () => {
    // A raw Ed25519 signature over the canonical JSON alone must not verify.
    const e = signInEnvelope(key);
    const { sig: _sig, ...unsigned } = e;
    const bare = signEnvelope(unsigned, key.privateKey);
    expect(bare.sig).toBe(e.sig);
    const raw = sign(null, Buffer.from(canonicalize(unsigned)), key.privateKey).toString('base64url');
    expect(verifySignature({ ...e, sig: raw }, key.publicKey)).toBe(false);
  });
});

describe('sealing', () => {
  const header = { id: uuidv7(T0), type: 'signin.attempted', tenant: 'northwind', subject: uuidv7(T0 - 1) };
  const dek = randomBytes(32);

  it('round-trips the personal fields', () => {
    expect(open(seal(samplePii, dek, sealingAad(header)), dek, sealingAad(header))).toEqual(samplePii);
  });

  it('uses a fresh IV every time', () => {
    const a = seal(samplePii, dek, sealingAad(header));
    const b = seal(samplePii, dek, sealingAad(header));
    expect(a.iv).not.toBe(b.iv);
    expect(a.ct).not.toBe(b.ct);
  });

  it('fails with the wrong key', () => {
    const sealed = seal(samplePii, dek, sealingAad(header));
    expect(() => open(sealed, randomBytes(32), sealingAad(header))).toThrow();
  });

  it.each([
    ['event id', { id: uuidv7(T0 + 1) }],
    ['subject', { subject: uuidv7(T0 + 2) }],
    ['tenant', { tenant: 'contoso' }],
    ['type', { type: 'detection.raised' }],
  ])('is bound to its %s', (_what, change) => {
    const sealed = seal(samplePii, dek, sealingAad(header));
    expect(() => open(sealed, dek, sealingAad({ ...header, ...change }))).toThrow();
  });

  it('detects a flipped ciphertext bit', () => {
    const sealed = seal(samplePii, dek, sealingAad(header));
    const ct = Buffer.from(sealed.ct, 'base64url');
    ct[0]! ^= 1;
    expect(() => open({ ...sealed, ct: ct.toString('base64url') }, dek, sealingAad(header))).toThrow();
  });
});

describe('uuidv7', () => {
  it('is a version 7, variant 1 UUID that sorts by time', () => {
    const a = uuidv7(T0);
    const b = uuidv7(T0 + 1);
    expect(a).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(a < b).toBe(true);
    expect(Number.parseInt(a.replaceAll('-', '').slice(0, 12), 16)).toBe(T0);
  });
});

describe('TrustRegistry', () => {
  it('refuses keys that are not Ed25519', () => {
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    expect(() =>
      TrustRegistry.fromDocument({
        keys: [
          {
            kid: 'x',
            producer: 'ingest',
            types: ['signin.attempted'],
            publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
            notBefore: '2026-01-01T00:00:00.000Z',
            revokedAt: null,
          },
        ],
      }),
    ).toThrow(/Ed25519/);
  });

  it('refuses duplicate key ids', () => {
    const key = testKey('ingest');
    expect(() => trustFor([{ key, types: ['signin.attempted'] }, { key, types: ['signin.attempted'] }])).toThrow(/duplicate/);
  });

  it('refuses unknown event types', () => {
    const key = testKey('ingest');
    expect(() => trustFor([{ key, types: ['signin.deleted' as never] }])).toThrow();
  });
});
