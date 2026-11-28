import { createCipheriv, createDecipheriv, randomBytes, sign, verify, type KeyObject } from 'node:crypto';
import { canonicalize } from './canonical.ts';
import type { Envelope, EventType, Sealed, Unsigned } from './schema.ts';

// Domain separation: a signature or ciphertext made for one purpose can't be
// passed off as valid for another, even if the bytes happen to line up.
const SIGNING_CONTEXT = 'custody/envelope/v1\n';
const SEALING_CONTEXT = 'custody/sealed/v1\n';

/** The exact bytes an envelope signature covers: every field except `sig`. */
export function signingInput(envelope: Unsigned | Envelope): Buffer {
  const { sig: _sig, ...unsigned } = envelope as Envelope;
  return Buffer.from(SIGNING_CONTEXT + canonicalize(unsigned), 'utf8');
}

export function signEnvelope<T extends EventType>(unsigned: Unsigned<T>, privateKey: KeyObject): Envelope<T> {
  const sig = sign(null, signingInput(unsigned), privateKey).toString('base64url');
  return { ...unsigned, sig } as Envelope<T>;
}

export function verifySignature(envelope: Envelope, publicKey: KeyObject): boolean {
  const sig = Buffer.from(envelope.sig, 'base64url');
  if (sig.length !== 64) return false;
  return verify(null, signingInput(envelope), publicKey, sig);
}

/**
 * Associated data for a sealed block. It binds the ciphertext to the event it
 * travels in, so a sealed block lifted into another event (or another
 * subject's event) fails to open even before the signature is checked.
 */
export function sealingAad(header: { id: string; type: string; tenant: string; subject: string }): Buffer {
  const { id, type, tenant, subject } = header;
  return Buffer.from(SEALING_CONTEXT + canonicalize({ id, subject, tenant, type }), 'utf8');
}

export function seal(plain: unknown, dek: Buffer, aad: Buffer): Sealed {
  if (dek.length !== 32) throw new Error('data key must be 32 bytes');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', dek, iv);
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(canonicalize(plain), 'utf8'), cipher.final()]);
  return {
    alg: 'A256GCM',
    iv: iv.toString('base64url'),
    ct: ct.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'),
  };
}

/** Throws if the key is wrong, the block was altered, or it belongs to another event. */
export function open(sealed: Sealed, dek: Buffer, aad: Buffer): unknown {
  const decipher = createDecipheriv('aes-256-gcm', dek, Buffer.from(sealed.iv, 'base64url'), { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(Buffer.from(sealed.tag, 'base64url'));
  const plain = Buffer.concat([decipher.update(Buffer.from(sealed.ct, 'base64url')), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

/**
 * UUIDv7 (RFC 9562): 48-bit Unix milliseconds, then random bits. Ids sort by
 * creation time, which keeps index inserts in the read model append-mostly.
 */
export function uuidv7(now = Date.now()): string {
  const b = randomBytes(16);
  b.writeUIntBE(now, 0, 6);
  b[6] = 0x70 | (b[6]! & 0x0f);
  b[8] = 0x80 | (b[8]! & 0x3f);
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
