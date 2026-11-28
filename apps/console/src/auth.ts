import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import {
  Body,
  CanActivate,
  Controller,
  createParamDecorator,
  Delete,
  ExecutionContext,
  ForbiddenException,
  Get,
  HttpCode,
  HttpException,
  HttpStatus,
  Injectable,
  Post,
  Req,
  Res,
  SetMetadata,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { jwtVerify, SignJWT } from 'jose';
import { z } from 'zod';

export const ROLES = ['analyst', 'investigator', 'privacy-officer'] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = {
  analyst: ['events:read', 'detections:read', 'quarantine:read'],
  investigator: ['events:read', 'detections:read', 'quarantine:read', 'pii:reveal', 'audit:read'],
  'privacy-officer': ['events:read', 'detections:read', 'audit:read', 'subjects:erase'],
} as const satisfies Record<Role, readonly string[]>;
export type Permission = (typeof PERMISSIONS)[Role][number];

export interface User {
  email: string;
  name: string;
  tenant: string;
  role: Role;
}

export interface StoredUser extends User {
  passwordHash: string;
}

export const COOKIE = 'custody_session';
const SESSION_TTL_S = 30 * 60;

interface Request {
  headers: Record<string, string | string[] | undefined>;
  method: string;
  ip: string;
  cookies?: Record<string, string | undefined>;
  user?: User;
}
interface Reply {
  setCookie(name: string, value: string, options: Record<string, unknown>): unknown;
  clearCookie(name: string, options: Record<string, unknown>): unknown;
}

/** scrypt$N$r$p$salt$hash, as written by tools/setup.ts. */
export function verifyPassword(password: string, stored: string): boolean {
  const [scheme, n, r, p, salt, hash] = stored.split('$');
  if (scheme !== 'scrypt' || !salt || !hash) return false;
  const expected = Buffer.from(hash, 'base64');
  const actual = scryptSync(password, Buffer.from(salt, 'base64'), expected.length, { N: Number(n), r: Number(r), p: Number(p) });
  return timingSafeEqual(actual, expected);
}

// Checked against when the email is unknown, so a miss costs as much as a hit.
const DECOY = `scrypt$16384$8$1$${randomBytes(16).toString('base64')}$${randomBytes(32).toString('base64')}`;

@Injectable()
export class Sessions {
  private readonly users: Map<string, StoredUser>;
  private readonly key: Uint8Array;
  private readonly attempts = new Map<string, number[]>();

  constructor(users: StoredUser[], sessionKeyBase64: string) {
    this.users = new Map(users.map((u) => [u.email.toLowerCase(), u]));
    this.key = Buffer.from(sessionKeyBase64, 'base64');
    if (this.key.length < 32) throw new Error('session key must be at least 32 bytes');
  }

  async login(email: string, password: string, ip: string): Promise<{ user: User; token: string }> {
    const throttleKey = `${email.toLowerCase()}|${ip}`;
    this.throttle(throttleKey);
    const stored = this.users.get(email.toLowerCase());
    const ok = verifyPassword(password, stored?.passwordHash ?? DECOY) && stored !== undefined;
    if (!ok) {
      this.recordFailure(throttleKey);
      throw new UnauthorizedException('wrong email or password');
    }
    this.attempts.delete(throttleKey);
    const { passwordHash: _hash, ...user } = stored;
    const token = await new SignJWT({ name: user.name, tenant: user.tenant, role: user.role })
      .setProtectedHeader({ alg: 'HS256' })
      .setSubject(user.email)
      .setIssuedAt()
      .setExpirationTime(`${SESSION_TTL_S}s`)
      .setAudience('custody-console')
      .sign(this.key);
    return { user, token };
  }

  async verify(token: string | undefined): Promise<User | null> {
    if (!token) return null;
    try {
      const { payload } = await jwtVerify(token, this.key, { algorithms: ['HS256'], audience: 'custody-console' });
      const user = this.users.get(String(payload.sub).toLowerCase());
      // Role and tenant come from the server's user list, not the token, so a
      // role change applies on the next request rather than at token expiry.
      if (!user) return null;
      const { passwordHash: _hash, ...rest } = user;
      return rest;
    } catch {
      return null;
    }
  }

  /** After 5 failed attempts for an email from one IP, refuse for the rest of the minute. */
  private throttle(key: string): void {
    const now = Date.now();
    const recent = (this.attempts.get(key) ?? []).filter((t) => now - t < 60_000);
    this.attempts.set(key, recent);
    if (recent.length >= 5) {
      const retryAfter = Math.ceil((recent[0]! + 60_000 - now) / 1000);
      throw new HttpException({ statusCode: 429, message: 'too many failed sign-in attempts', retryAfter }, HttpStatus.TOO_MANY_REQUESTS);
    }
  }

  private recordFailure(key: string): void {
    if (this.attempts.size > 10_000) this.attempts.clear();
    this.attempts.set(key, [...(this.attempts.get(key) ?? []), Date.now()]);
  }
}

const REQUIRES = 'custody:requires';
const PUBLIC = 'custody:public';

/** The permission a handler needs. Handlers without one only need a session. */
export const Requires = (permission: Permission) => SetMetadata(REQUIRES, permission);
export const Public = () => SetMetadata(PUBLIC, true);
export const CurrentUser = createParamDecorator((_: unknown, ctx: ExecutionContext): User => ctx.switchToHttp().getRequest<Request>().user!);

export const can = (user: User, permission: Permission) => (PERMISSIONS[user.role] as readonly string[]).includes(permission);

/**
 * Global guard: a valid session on every /api route except those marked
 * @Public, the handler's permission, and for state-changing requests an
 * Origin from the allow-list (the session cookie is also SameSite=Strict).
 */
@Injectable()
export class AuthGuard implements CanActivate {
  private readonly origins: Set<string>;

  constructor(
    private readonly sessions: Sessions,
    private readonly reflector: Reflector,
  ) {
    this.origins = new Set(
      (process.env.CONSOLE_ORIGINS ?? 'http://localhost:4300,http://127.0.0.1:4300,http://localhost:5173,http://127.0.0.1:5173').split(','),
    );
  }

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const req = ctx.switchToHttp().getRequest<Request>();
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      const origin = req.headers.origin;
      if (typeof origin === 'string' && !this.origins.has(origin)) throw new ForbiddenException(`origin ${origin} is not allowed`);
      if (!String(req.headers['content-type'] ?? '').startsWith('application/json')) {
        throw new HttpException('expected application/json', HttpStatus.UNSUPPORTED_MEDIA_TYPE);
      }
    }
    const handler = ctx.getHandler();
    const cls = ctx.getClass();
    if (this.reflector.getAllAndOverride<boolean>(PUBLIC, [handler, cls])) return true;

    const user = await this.sessions.verify(req.cookies?.[COOKIE]);
    if (!user) throw new UnauthorizedException('sign in first');
    req.user = user;
    const needed = this.reflector.getAllAndOverride<Permission | undefined>(REQUIRES, [handler, cls]);
    if (needed && !can(user, needed)) throw new ForbiddenException(`${user.role} may not ${needed}`);
    return true;
  }
}

const Login = z.strictObject({ email: z.string().max(254), password: z.string().max(200) });

@Controller('api/session')
export class SessionController {
  constructor(private readonly sessions: Sessions) {}

  @Post()
  @Public()
  @HttpCode(200)
  async login(@Body() body: unknown, @Req() req: Request, @Res({ passthrough: true }) reply: Reply) {
    const parsed = Login.safeParse(body);
    if (!parsed.success) throw new UnauthorizedException('wrong email or password');
    const { user, token } = await this.sessions.login(parsed.data.email, parsed.data.password, req.ip);
    reply.setCookie(COOKIE, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.COOKIE_SECURE === '1',
      path: '/api',
      maxAge: SESSION_TTL_S,
    });
    return { user, permissions: PERMISSIONS[user.role] };
  }

  @Get()
  me(@CurrentUser() user: User) {
    return { user, permissions: PERMISSIONS[user.role] };
  }

  @Delete()
  @HttpCode(204)
  logout(@Res({ passthrough: true }) reply: Reply) {
    reply.clearCookie(COOKIE, { path: '/api' });
  }
}
