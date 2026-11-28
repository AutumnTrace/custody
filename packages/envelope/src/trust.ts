import { createPublicKey, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { EVENT_TYPES, isoTime, slug, type EventType } from './schema.ts';

const TrustDocument = z.strictObject({
  keys: z.array(
    z.strictObject({
      kid: z.string().min(1).max(64),
      producer: slug,
      types: z.array(z.enum(EVENT_TYPES)).min(1),
      publicKeyPem: z.string().startsWith('-----BEGIN PUBLIC KEY-----'),
      notBefore: isoTime,
      revokedAt: isoTime.nullable(),
    }),
  ),
});
export type TrustDocument = z.input<typeof TrustDocument>;

export interface TrustedKey {
  kid: string;
  producer: string;
  types: ReadonlySet<EventType>;
  publicKey: KeyObject;
  /** Unix ms. Records the broker appended before this are rejected. */
  notBefore: number;
  /** Unix ms, or null. Records the broker appended at or after this are rejected. */
  revokedAt: number | null;
}

/**
 * Which keys may sign, for which producer, which event types, and when.
 * Every consumer loads the same document; nothing in an event can extend it.
 */
export class TrustRegistry {
  private readonly keys: ReadonlyMap<string, TrustedKey>;

  private constructor(keys: ReadonlyMap<string, TrustedKey>) {
    this.keys = keys;
  }

  static fromDocument(input: unknown): TrustRegistry {
    const doc = TrustDocument.parse(input);
    const keys = new Map<string, TrustedKey>();
    for (const k of doc.keys) {
      if (keys.has(k.kid)) throw new Error(`duplicate kid ${k.kid}`);
      const publicKey = createPublicKey(k.publicKeyPem);
      if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error(`${k.kid}: only Ed25519 keys are trusted`);
      keys.set(k.kid, {
        kid: k.kid,
        producer: k.producer,
        types: new Set(k.types),
        publicKey,
        notBefore: Date.parse(k.notBefore),
        revokedAt: k.revokedAt === null ? null : Date.parse(k.revokedAt),
      });
    }
    return new TrustRegistry(keys);
  }

  get(kid: string): TrustedKey | undefined {
    return this.keys.get(kid);
  }

  get size(): number {
    return this.keys.size;
  }

  list(): TrustedKey[] {
    return [...this.keys.values()];
  }
}
