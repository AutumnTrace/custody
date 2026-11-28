import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { uuidv7 } from '@custody/envelope';
import { LRUCache } from 'lru-cache';
import type { Pool, PoolClient } from 'pg';

/**
 * Wraps per-subject data keys under the key-encryption key. In production the
 * KEK lives in a KMS and wrap/unwrap are KMS calls; here it's a 32-byte
 * secret, with the same interface.
 */
export class KeyWrapper {
  readonly #kek: Buffer;

  constructor(kekBase64: string) {
    this.#kek = Buffer.from(kekBase64, 'base64');
    if (this.#kek.length !== 32) throw new Error('KEK must be 32 bytes');
  }

  /** iv (12) | tag (16) | wrapped key (32). The AAD ties a wrapped key to its subject. */
  wrap(dek: Buffer, tenant: string, subject: string): Buffer {
    const iv = randomBytes(12);
    const c = createCipheriv('aes-256-gcm', this.#kek, iv);
    c.setAAD(aad(tenant, subject));
    const ct = Buffer.concat([c.update(dek), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), ct]);
  }

  unwrap(blob: Buffer, tenant: string, subject: string): Buffer {
    const d = createDecipheriv('aes-256-gcm', this.#kek, blob.subarray(0, 12), { authTagLength: 16 });
    d.setAAD(aad(tenant, subject));
    d.setAuthTag(blob.subarray(12, 28));
    return Buffer.concat([d.update(blob.subarray(28)), d.final()]);
  }
}

const aad = (tenant: string, subject: string) => Buffer.from(`custody/dek/v1\n${tenant}\n${subject}`, 'utf8');

/**
 * Keyed hashes under the ingest pepper. They let ingest find a person's
 * pseudonym, or group attempts by IP, without storing the email or IP.
 */
export class Pepper {
  readonly #key: Buffer;

  constructor(pepperBase64: string) {
    this.#key = Buffer.from(pepperBase64, 'base64');
    if (this.#key.length < 32) throw new Error('pepper must be at least 32 bytes');
  }

  email(tenant: string, email: string): Buffer {
    return createHmac('sha256', this.#key).update(`email\n${tenant}\n${email.trim().toLowerCase()}`).digest();
  }

  /** 16 bytes, base64url: the `ipToken` of a sign-in. */
  ip(tenant: string, ip: string): string {
    return createHmac('sha256', this.#key).update(`ip\n${tenant}\n${ip}`).digest().subarray(0, 16).toString('base64url');
  }
}

export interface SubjectKey {
  subject: string;
  dek: Buffer;
}

export interface VaultOptions {
  cacheSize?: number;
  cacheTtlMs?: number;
}

/**
 * One random pseudonym and one data key per (tenant, person). The pseudonym
 * is random rather than derived from the email, so once the row is deleted
 * nothing links it back to the person: that deletion is the erasure. Every
 * sealed field ever written for the subject becomes unreadable, while the
 * events themselves stay in Kafka, immutable and still verifiable.
 *
 * Unwrapped keys are cached. An erasure on another instance is invisible to
 * this cache until the `subject.erased` event arrives (then `evict` runs), and
 * the TTL bounds the gap if that event is lost.
 */
export class SubjectVault {
  private readonly pool: Pool;
  private readonly wrapper: KeyWrapper;
  private readonly bySubject: LRUCache<string, Buffer>;
  private readonly byEmail: LRUCache<string, string>;

  constructor(pool: Pool, wrapper: KeyWrapper, options: VaultOptions = {}) {
    this.pool = pool;
    this.wrapper = wrapper;
    const max = options.cacheSize ?? 50_000;
    const ttl = options.cacheTtlMs ?? 60_000;
    this.bySubject = new LRUCache({ max, ttl });
    this.byEmail = new LRUCache({ max, ttl });
  }

  /** Finds or creates the subject for a person. Used by ingest. */
  async resolve(tenant: string, emailHmac: Buffer): Promise<SubjectKey & { created: boolean }> {
    const emailKey = `${tenant}:${emailHmac.toString('base64url')}`;
    const cachedSubject = this.byEmail.get(emailKey);
    if (cachedSubject) {
      const dek = this.bySubject.get(`${tenant}:${cachedSubject}`);
      if (dek) return { subject: cachedSubject, dek, created: false };
    }

    const subject = uuidv7();
    const dek = randomBytes(32);
    const inserted = await this.pool.query<{ subject: string }>(
      `insert into vault.subjects (tenant, subject, email_hmac, wrapped_dek) values ($1, $2, $3, $4)
       on conflict (tenant, email_hmac) do nothing returning subject`,
      [tenant, subject, emailHmac, this.wrapper.wrap(dek, tenant, subject)],
    );
    let result: SubjectKey & { created: boolean };
    if (inserted.rowCount === 1) {
      result = { subject, dek, created: true };
    } else {
      // Someone else (or another instance) created it first.
      const existing = await this.pool.query<{ subject: string; wrapped_dek: Buffer }>(
        'select subject, wrapped_dek from vault.subjects where tenant = $1 and email_hmac = $2',
        [tenant, emailHmac],
      );
      const row = existing.rows[0];
      if (!row) throw new Error('subject vanished during resolve (erased concurrently)');
      result = { subject: row.subject, dek: this.wrapper.unwrap(row.wrapped_dek, tenant, row.subject), created: false };
    }
    this.byEmail.set(emailKey, result.subject);
    this.bySubject.set(`${tenant}:${result.subject}`, result.dek);
    return result;
  }

  /** The data key for a subject, or null once it has been erased. Used by the console to reveal. */
  async dekFor(tenant: string, subject: string): Promise<Buffer | null> {
    const cached = this.bySubject.get(`${tenant}:${subject}`);
    if (cached) return cached;
    const { rows } = await this.pool.query<{ wrapped_dek: Buffer }>(
      'select wrapped_dek from vault.subjects where tenant = $1 and subject = $2',
      [tenant, subject],
    );
    if (!rows[0]) return null;
    const dek = this.wrapper.unwrap(rows[0].wrapped_dek, tenant, subject);
    this.bySubject.set(`${tenant}:${subject}`, dek);
    return dek;
  }

  /**
   * Deletes the subject's key inside the caller's transaction, so the erasure
   * and the outbox row announcing it commit together. Returns false if there
   * was nothing to erase.
   */
  async erase(client: PoolClient, tenant: string, subject: string): Promise<boolean> {
    const { rowCount } = await client.query('delete from vault.subjects where tenant = $1 and subject = $2', [tenant, subject]);
    this.evict(tenant, subject);
    return rowCount === 1;
  }

  evict(tenant: string, subject: string): void {
    this.bySubject.delete(`${tenant}:${subject}`);
    for (const [k, s] of this.byEmail.entries()) if (s === subject && k.startsWith(`${tenant}:`)) this.byEmail.delete(k);
  }
}
