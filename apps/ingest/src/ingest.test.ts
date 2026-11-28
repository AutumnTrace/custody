import { createHash, randomBytes } from 'node:crypto';
import { HttpException, UnauthorizedException } from '@nestjs/common';
import { open, sealingAad, verifyRecord, WindowedDedupe, type Envelope } from '@custody/envelope';
import { policy, recordOf, testKey, trustFor } from '@custody/envelope/testkit';
import { EnvelopeProducer, Metrics, Pepper, type SubjectVault } from '@custody/platform';
import { describe, expect, it } from 'vitest';
import { SignInRequest, SignInService } from './signins.ts';
import { TenantKeys, TenantRateLimit } from './tenants.ts';

describe('TenantKeys', () => {
  const keys = { northwind: 'ck_northwind_aaaaaaaaaaaaaaaaaaaa', contoso: 'ck_contoso_bbbbbbbbbbbbbbbbbbbbbb' };
  const hashed = Object.fromEntries(Object.entries(keys).map(([t, k]) => [t, createHash('sha256').update(k).digest('hex')]));
  const tenants = new TenantKeys(hashed);

  it('maps a key to its tenant', () => {
    expect(tenants.authenticate(`Bearer ${keys.contoso}`)).toBe('contoso');
  });

  it.each([undefined, '', 'Basic abc', `Bearer ${keys.northwind}x`, 'Bearer ck_short', `bearer ${keys.northwind}`])('refuses %j', (header) => {
    expect(() => tenants.authenticate(header)).toThrow(UnauthorizedException);
  });
});

describe('TenantRateLimit', () => {
  it('allows a burst, then refills at the rate', () => {
    let now = 0;
    const limit = new TenantRateLimit(100, 200, () => now);
    limit.take('t', 200);
    expect(() => limit.take('t', 1)).toThrow(HttpException);
    now += 500; // half a second: 50 tokens back
    limit.take('t', 50);
    expect(() => limit.take('t', 1)).toThrow();
  });

  it('keeps tenants apart', () => {
    const limit = new TenantRateLimit(10, 10, () => 0);
    limit.take('a', 10);
    expect(() => limit.take('b', 10)).not.toThrow();
  });

  it('says when to come back', () => {
    const limit = new TenantRateLimit(100, 100, () => 0);
    limit.take('t', 100);
    try {
      limit.take('t', 300);
      expect.unreachable();
    } catch (err) {
      expect((err as HttpException).getStatus()).toBe(429);
      expect((err as HttpException).getResponse()).toMatchObject({ retryAfter: 3 });
    }
  });
});

describe('SignInService.build', () => {
  const key = testKey('ingest', 'ingest-k1');
  const trust = trustFor([{ key, types: ['signin.attempted'] }]);
  const deks = new Map<string, { subject: string; dek: Buffer }>();
  const vault = {
    resolve: async (tenant: string, emailHmac: Buffer) => {
      const k = `${tenant}:${emailHmac.toString('hex')}`;
      if (!deks.has(k)) deks.set(k, { subject: '0190c3f0-0000-7000-8000-' + randomBytes(6).toString('hex'), dek: randomBytes(32) });
      return { ...deks.get(k)!, created: false };
    },
  } as unknown as SubjectVault;
  const pepper = new Pepper(randomBytes(32).toString('base64'));
  const metrics = new Metrics({ service: 'test', instance: 'test' });
  const fakeKafka = { producer: () => ({}) } as never;
  const producer = new EnvelopeProducer(fakeKafka, 'ingest', { kid: key.kid, privateKeyPem: key.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }, metrics);
  const service = new SignInService(vault, pepper, producer);

  const request = SignInRequest.parse({
    email: 'Dana@Northwind.test',
    ip: '203.0.113.7',
    userAgent: 'Mozilla/5.0',
    outcome: 'failure',
    method: 'password',
    geo: { country: 'MD', city: 'Chisinau', lat: 47.01, lon: 28.86 },
  });

  it('builds an envelope every consumer accepts', async () => {
    const e = await service.build('northwind', request);
    const verdict = verifyRecord(recordOf(e), { trust, policy, dedupe: new WindowedDedupe(300_000, policy) });
    expect(verdict.ok).toBe(true);
    expect(e.data.failure).toBe('bad-password');
  });

  it('puts no personal data in the clear', async () => {
    const e = await service.build('northwind', request);
    const wire = JSON.stringify(e).toLowerCase();
    expect(wire).not.toContain('dana');
    expect(wire).not.toContain('203.0.113.7');
    expect(wire).not.toContain('mozilla');
  });

  it('seals email, IP and user agent under the subject key, bound to the event', async () => {
    const e = (await service.build('northwind', request)) as Envelope<'signin.attempted'>;
    const { dek } = [...deks.values()].find((d) => d.subject === e.subject)!;
    expect(open(e.sealed!, dek, sealingAad(e))).toEqual({ email: 'Dana@Northwind.test', ip: '203.0.113.7', userAgent: 'Mozilla/5.0' });
  });

  it('gives one person one pseudonym per tenant, case-insensitively', async () => {
    const a = await service.build('northwind', request);
    const b = await service.build('northwind', { ...request, email: 'dana@northwind.TEST' });
    const c = await service.build('contoso', request);
    expect(a.subject).toBe(b.subject);
    expect(c.subject).not.toBe(a.subject);
  });

  it('tokenises the IP per tenant', async () => {
    const a = await service.build('northwind', request);
    const b = await service.build('contoso', request);
    expect(a.data.ipToken).toHaveLength(22);
    expect(a.data.ipToken).not.toBe(b.data.ipToken);
  });

  it('refuses unknown request fields, such as a tenant', () => {
    expect(SignInRequest.safeParse({ ...request, tenant: 'contoso' }).success).toBe(false);
  });
});
