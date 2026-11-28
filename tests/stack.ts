// Client helpers for integration tests. They talk to a running stack: the
// native or compose broker, ingest, detector(s) and console.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { secretsDir } from '@custody/platform/kafka-client';

export const INGEST = process.env.INGEST_URL ?? 'http://127.0.0.1:4100';
export const CONSOLE = process.env.CONSOLE_URL ?? 'http://127.0.0.1:4300';

const demo = <T>(file: string): T => JSON.parse(readFileSync(join(secretsDir(), 'demo', file), 'utf8')) as T;
export const tenantKeys = () => demo<Record<string, string>>('tenants.json');
export const logins = () => demo<{ email: string; password: string; role: string; tenant: string }[]>('logins.json');

export function signIn(email: string, overrides: Record<string, unknown> = {}) {
  return {
    email,
    ip: '198.51.100.23',
    userAgent: 'integration-test',
    outcome: 'failure',
    method: 'password',
    failure: 'bad-password',
    geo: { country: 'MD', city: 'Chisinau', lat: 47.01, lon: 28.86 },
    ...overrides,
  };
}

export async function ingest(tenant: string, events: Record<string, unknown>[]): Promise<string[]> {
  const res = await fetch(`${INGEST}/v1/signins/batch`, {
    method: 'POST',
    headers: { authorization: `Bearer ${tenantKeys()[tenant]}`, 'content-type': 'application/json' },
    body: JSON.stringify({ events }),
  });
  if (res.status !== 202) throw new Error(`ingest answered ${res.status}: ${await res.text()}`);
  return ((await res.json()) as { ids: string[] }).ids;
}

export class ConsoleClient {
  private constructor(private readonly cookie: string) {}

  static async as(role: string, tenant = 'northwind'): Promise<ConsoleClient> {
    const login = logins().find((l) => l.role === role && l.tenant === tenant);
    if (!login) throw new Error(`no ${role} in ${tenant}`);
    const res = await fetch(`${CONSOLE}/api/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: login.email, password: login.password }),
    });
    if (!res.ok) throw new Error(`login as ${role} failed: ${res.status}`);
    return new ConsoleClient(res.headers.get('set-cookie')!.split(';')[0]!);
  }

  async get<T = unknown>(path: string): Promise<{ status: number; body: T }> {
    const res = await fetch(`${CONSOLE}${path}`, { headers: { cookie: this.cookie } });
    return { status: res.status, body: (await res.json()) as T };
  }

  async post<T = unknown>(path: string, body: unknown): Promise<{ status: number; body: T }> {
    const res = await fetch(`${CONSOLE}${path}`, {
      method: 'POST',
      headers: { cookie: this.cookie, 'content-type': 'application/json', origin: CONSOLE },
      body: JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json()) as T };
  }
}

export async function eventually<T>(probe: () => Promise<T | undefined | null | false>, timeoutMs = 20_000, what = 'condition'): Promise<T> {
  const until = Date.now() + timeoutMs;
  for (;;) {
    const value = await probe();
    if (value) return value;
    if (Date.now() > until) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

export interface EventRow {
  id: string;
  subject: string;
  outcome: string;
  sealed: boolean;
  erased: boolean;
  appendedAt: string;
  ts: string;
}

export const findEvent = (c: ConsoleClient, id: string, subject?: string) =>
  eventually(async () => {
    const { body } = await c.get<{ items: EventRow[] }>(`/api/events?limit=200${subject ? `&subject=${subject}` : ''}`);
    return body.items.find((e) => e.id === id);
  }, 20_000, `event ${id} in the console`);
