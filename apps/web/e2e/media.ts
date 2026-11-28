// Captures the README screenshots from a running stack under load.
//   node apps/web/e2e/media.ts            (from the repo root, stack running)
// Writes docs/media/{overview,events-reveal,quarantine}.png.

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { chromium } from '@playwright/test';
import { logins, postSignIns, repo, uniqueEmail } from './stack.ts';

const base = process.env.E2E_BASE_URL ?? 'http://127.0.0.1:4300';
const out = join(repo, 'docs', 'media');
mkdirSync(out, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1360, height: 900 }, deviceScaleFactor: 2, colorScheme: 'light' });
const ivan = logins().find((l) => l.role === 'investigator' && l.tenant === 'northwind')!;

await page.goto(base);
await page.getByLabel('Email').fill(ivan.email);
await page.getByLabel('Password').fill(ivan.password);
await page.getByRole('button', { name: 'Sign in' }).click();
await page.locator('.who').waitFor();

// Let the throughput chart fill with samples from the running load.
await page.waitForTimeout(Number(process.env.MEDIA_WAIT_MS ?? 30_000));
await page.screenshot({ path: join(out, 'overview.png'), fullPage: true });

const email = uniqueEmail('dana.rusu');
const [id] = await postSignIns('northwind', email, 1, { ip: '203.0.113.48', userAgent: 'Mozilla/5.0 (Windows NT 10.0) Firefox/146.0' });
await page.getByRole('link', { name: 'Events' }).click();
const row = page.locator(`tr[data-event="${id}"]`);
await row.waitFor();
await row.getByRole('button', { name: /Reveal/ }).click();
const dialog = page.getByRole('dialog');
await dialog.getByLabel(/Reason/).fill('SEC-2207 account takeover review');
await dialog.getByRole('button', { name: 'Reveal' }).click();
await dialog.locator('[data-pii="email"]').waitFor();
await page.screenshot({ path: join(out, 'events-reveal.png') });
await dialog.getByRole('button', { name: 'Close' }).click();

await page.getByRole('link', { name: 'Quarantine' }).click();
await page.locator('tr[data-reason]').first().waitFor();
await page.waitForTimeout(500);
await page.screenshot({ path: join(out, 'quarantine.png') });

await browser.close();
console.log(`screenshots in ${out}`);
