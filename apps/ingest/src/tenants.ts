import { createHash, timingSafeEqual } from 'node:crypto';
import { HttpException, HttpStatus, UnauthorizedException } from '@nestjs/common';

/**
 * Tenant API keys. Ingest only stores SHA-256 hashes, and compares against
 * every tenant on every request so the time taken says nothing about which
 * tenant (if any) a key is close to.
 */
export class TenantKeys {
  private readonly hashes: [string, Buffer][];

  constructor(hashes: Record<string, string>) {
    this.hashes = Object.entries(hashes).map(([tenant, hex]) => [tenant, Buffer.from(hex, 'hex')]);
  }

  authenticate(authorization: string | undefined): string {
    const match = /^Bearer (ck_[A-Za-z0-9_-]{8,128})$/.exec(authorization ?? '');
    if (!match) throw new UnauthorizedException('expected "Authorization: Bearer ck_..."');
    const presented = createHash('sha256').update(match[1]!).digest();
    let tenant: string | null = null;
    for (const [name, hash] of this.hashes) {
      if (timingSafeEqual(presented, hash)) tenant = name;
    }
    if (tenant === null) throw new UnauthorizedException('unknown API key');
    return tenant;
  }
}

/**
 * Token bucket per tenant: `rate` events per second, bursts up to `burst`.
 * A batch takes as many tokens as it has events, all or nothing.
 */
export class TenantRateLimit {
  private readonly buckets = new Map<string, { tokens: number; at: number }>();
  private readonly rate: number;
  private readonly burst: number;
  private readonly now: () => number;

  constructor(rate: number, burst: number, now: () => number = () => performance.now()) {
    this.rate = rate;
    this.burst = burst;
    this.now = now;
  }

  take(tenant: string, n: number): void {
    const t = this.now();
    const b = this.buckets.get(tenant) ?? { tokens: this.burst, at: t };
    b.tokens = Math.min(this.burst, b.tokens + ((t - b.at) / 1000) * this.rate);
    b.at = t;
    this.buckets.set(tenant, b);
    if (n > b.tokens) {
      const waitS = Math.max(1, Math.ceil((n - b.tokens) / this.rate));
      throw new HttpException({ statusCode: 429, message: `rate limit: ${this.rate}/s for ${tenant}`, retryAfter: waitS }, HttpStatus.TOO_MANY_REQUESTS);
    }
    b.tokens -= n;
  }
}
