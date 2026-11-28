import { randomBytes, scryptSync } from 'node:crypto';
import { ForbiddenException, HttpException, UnauthorizedException, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { SignJWT } from 'jose';
import { describe, expect, it } from 'vitest';
import { AuthGuard, can, COOKIE, PERMISSIONS, Requires, Sessions, verifyPassword, type StoredUser } from './auth.ts';

const hash = (password: string) => {
  const salt = randomBytes(16);
  return `scrypt$16384$8$1$${salt.toString('base64')}$${scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 }).toString('base64')}`;
};

const users: StoredUser[] = [
  { email: 'ana@northwind.test', name: 'Ana', tenant: 'northwind', role: 'analyst', passwordHash: hash('ana-password') },
  { email: 'ivan@northwind.test', name: 'Ivan', tenant: 'northwind', role: 'investigator', passwordHash: hash('ivan-password') },
];
const sessionKey = randomBytes(32).toString('base64');

describe('passwords', () => {
  it('verifies scrypt hashes in the setup format', () => {
    const h = hash('correct horse');
    expect(verifyPassword('correct horse', h)).toBe(true);
    expect(verifyPassword('Correct horse', h)).toBe(false);
    expect(verifyPassword('x', 'bcrypt$whatever')).toBe(false);
  });
});

describe('Sessions', () => {
  it('signs in with the right password, case-insensitive email', async () => {
    const s = new Sessions(users, sessionKey);
    const { user, token } = await s.login('IVAN@northwind.test', 'ivan-password', '127.0.0.1');
    expect(user).toEqual({ email: 'ivan@northwind.test', name: 'Ivan', tenant: 'northwind', role: 'investigator' });
    expect(await s.verify(token)).toEqual(user);
  });

  it('says the same thing for an unknown email and a wrong password', async () => {
    const s = new Sessions(users, sessionKey);
    const unknown = await s.login('nobody@northwind.test', 'x', '1').catch((e: Error) => e.message);
    const wrong = await s.login('ana@northwind.test', 'x', '1').catch((e: Error) => e.message);
    expect(unknown).toBe(wrong);
  });

  it('refuses tokens signed with another key, for another audience, or expired', async () => {
    const s = new Sessions(users, sessionKey);
    const other = new Sessions(users, randomBytes(32).toString('base64'));
    const { token } = await other.login('ana@northwind.test', 'ana-password', '1');
    expect(await s.verify(token)).toBeNull();

    const key = Buffer.from(sessionKey, 'base64');
    const wrongAudience = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setSubject('ana@northwind.test').setAudience('other').setExpirationTime('1h').sign(key);
    expect(await s.verify(wrongAudience)).toBeNull();
    const expired = await new SignJWT({}).setProtectedHeader({ alg: 'HS256' }).setSubject('ana@northwind.test').setAudience('custody-console').setExpirationTime(Math.floor(Date.now() / 1000) - 60).sign(key);
    expect(await s.verify(expired)).toBeNull();
  });

  it('takes role and tenant from the user list, not from the token', async () => {
    const key = Buffer.from(sessionKey, 'base64');
    const forged = await new SignJWT({ role: 'privacy-officer', tenant: 'contoso' })
      .setProtectedHeader({ alg: 'HS256' })
      .setSubject('ana@northwind.test')
      .setAudience('custody-console')
      .setExpirationTime('1h')
      .sign(key);
    expect(await new Sessions(users, sessionKey).verify(forged)).toMatchObject({ role: 'analyst', tenant: 'northwind' });
  });

  it('throttles repeated failures for one email and IP, but not successes', async () => {
    const s = new Sessions(users, sessionKey);
    for (let i = 0; i < 5; i++) await s.login('ana@northwind.test', 'nope', '10.0.0.1').catch(() => {});
    const blocked = await s.login('ana@northwind.test', 'ana-password', '10.0.0.1').catch((e: HttpException) => e.getStatus());
    expect(blocked).toBe(429);
    await expect(s.login('ana@northwind.test', 'ana-password', '10.0.0.2')).resolves.toBeDefined();
  });
});

describe('permissions', () => {
  it('give reveal to investigators only and erasure to privacy officers only', () => {
    const roles = Object.keys(PERMISSIONS) as (keyof typeof PERMISSIONS)[];
    expect(roles.filter((r) => can({ role: r } as never, 'pii:reveal'))).toEqual(['investigator']);
    expect(roles.filter((r) => can({ role: r } as never, 'subjects:erase'))).toEqual(['privacy-officer']);
  });
});

describe('AuthGuard', () => {
  const sessions = new Sessions(users, sessionKey);
  const guard = new AuthGuard(sessions, new Reflector());

  class Handlers {
    @Requires('pii:reveal')
    reveal() {}
    list() {}
  }

  const ctx = (req: Record<string, unknown>, handler: keyof Handlers): ExecutionContext =>
    ({
      switchToHttp: () => ({ getRequest: () => req }),
      getHandler: () => Handlers.prototype[handler],
      getClass: () => Handlers,
    }) as unknown as ExecutionContext;

  const tokenFor = async (email: string, password: string) => (await sessions.login(email, password, `ip-${email}`)).token;

  it('needs a session', async () => {
    await expect(guard.canActivate(ctx({ method: 'GET', headers: {}, cookies: {} }, 'list'))).rejects.toThrow(UnauthorizedException);
  });

  it('checks the handler permission', async () => {
    const ana = await tokenFor('ana@northwind.test', 'ana-password');
    const ivan = await tokenFor('ivan@northwind.test', 'ivan-password');
    const post = (token: string) => ({ method: 'POST', headers: { 'content-type': 'application/json' }, cookies: { [COOKIE]: token } });
    await expect(guard.canActivate(ctx(post(ana), 'reveal'))).rejects.toThrow(ForbiddenException);
    await expect(guard.canActivate(ctx(post(ivan), 'reveal'))).resolves.toBe(true);
  });

  it('refuses state changes from other origins or without a JSON body', async () => {
    const ivan = await tokenFor('ivan@northwind.test', 'ivan-password');
    const base = { method: 'POST', cookies: { [COOKIE]: ivan } };
    await expect(guard.canActivate(ctx({ ...base, headers: { 'content-type': 'application/json', origin: 'https://evil.example' } }, 'reveal'))).rejects.toThrow(
      ForbiddenException,
    );
    await expect(guard.canActivate(ctx({ ...base, headers: { 'content-type': 'text/plain' } }, 'reveal'))).rejects.toMatchObject({ status: 415 });
    await expect(guard.canActivate(ctx({ ...base, headers: { 'content-type': 'application/json', origin: 'http://localhost:5173' } }, 'reveal'))).resolves.toBe(true);
  });
});
