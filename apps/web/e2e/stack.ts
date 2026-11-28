import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { expect, type Page } from '@playwright/test';

export const repo = resolve(import.meta.dirname, '../../..');
const secrets = resolve(process.env.SECRETS_DIR ?? join(repo, '.secrets'));
const INGEST = process.env.INGEST_URL ?? 'http://127.0.0.1:4100';

const demo = <T>(file: string): T => JSON.parse(readFileSync(join(secrets, 'demo', file), 'utf8')) as T;
export const logins = () => demo<{ email: string; name: string; password: string; role: string; tenant: string }[]>('logins.json');

export const uniqueEmail = (label: string, tenant = 'northwind') => `${label}-${Date.now()}-${randomBytes(3).toString('hex')}@${tenant}.test`;

export async function postSignIns(tenant: string, email: string, n = 1, overrides: Record<string, unknown> = {}): Promise<string[]> {
  const key = demo<Record<string, string>>('tenants.json')[tenant];
  const events = Array.from({ length: n }, () => ({
    email,
    ip: '198.51.100.42',
    userAgent: 'playwright',
    outcome: 'failure',
    method: 'password',
    failure: 'bad-password',
    geo: { country: 'MD', city: 'Chisinau', lat: 47.01, lon: 28.86 },
    ...overrides,
  }));
  const res = await fetch(`${INGEST}/v1/signins/batch`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ events }),
  });
  expect(res.status).toBe(202);
  return ((await res.json()) as { ids: string[] }).ids;
}

export async function signInAs(page: Page, role: string, tenant = 'northwind') {
  const login = logins().find((l) => l.role === role && l.tenant === tenant)!;
  await page.goto('/');
  await page.getByLabel('Email').fill(login.email);
  await page.getByLabel('Password').fill(login.password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.locator('.who')).toContainText(login.name);
}

export async function openTab(page: Page, name: string) {
  await page.getByRole('navigation', { name: 'Sections' }).getByRole('link', { name }).click();
  await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
}

/** Runs one scenario of tools/attack.ts against the stack. */
export function attack(scenario: string) {
  const run = spawnSync(process.execPath, ['--conditions=source', 'tools/attack.ts', scenario], { cwd: repo, encoding: 'utf8', env: { ...process.env, SECRETS_DIR: secrets } });
  expect(run.status, run.stdout + run.stderr).toBe(0);
}
