// Load generator: realistic sign-in traffic against ingest's batch endpoint.
//
//   node tools/load.ts --events 50000 --batch 200 --concurrency 8
//   node tools/load.ts --duration 30 --rate 2000
//
// Mostly successful sign-ins from each user's home city, some failures, and a
// small share of attacks the detector should catch: bursts of failures for
// one account (brute force) and a success far from home minutes after one at
// home (impossible travel). Prints throughput and request latency.

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

const { values } = parseArgs({
  options: {
    url: { type: 'string', default: process.env.INGEST_URL ?? 'http://127.0.0.1:4100' },
    events: { type: 'string' },
    duration: { type: 'string' },
    rate: { type: 'string', default: '0' },
    batch: { type: 'string', default: '200' },
    concurrency: { type: 'string', default: '8' },
    users: { type: 'string', default: '5000' },
    attacks: { type: 'string', default: '0.01' },
    seed: { type: 'string', default: '1' },
    json: { type: 'boolean', default: false },
  },
});

const tenants: Record<string, string> = JSON.parse(readFileSync(join(resolve(process.env.SECRETS_DIR ?? '.secrets'), 'demo', 'tenants.json'), 'utf8'));
const tenantNames = Object.keys(tenants);
const batchSize = Number(values.batch);
const concurrency = Number(values.concurrency);
const usersPerTenant = Number(values.users);
const attackShare = Number(values.attacks);
const rate = Number(values.rate);
const total = values.events ? Number(values.events) : Infinity;
const deadline = values.duration ? Date.now() + Number(values.duration) * 1000 : Infinity;
if (!Number.isFinite(total) && !Number.isFinite(deadline)) {
  console.error('give --events or --duration');
  process.exit(2);
}

// Deterministic PRNG (mulberry32) so runs are comparable.
let state = Number(values.seed) >>> 0;
const random = () => {
  state = (state + 0x6d2b79f5) >>> 0;
  let t = state;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const pick = <T>(xs: readonly T[]) => xs[Math.floor(random() * xs.length)]!;

export const CITIES = [
  { city: 'Chisinau', country: 'MD', lat: 47.01, lon: 28.86 },
  { city: 'Bucharest', country: 'RO', lat: 44.43, lon: 26.1 },
  { city: 'Berlin', country: 'DE', lat: 52.52, lon: 13.4 },
  { city: 'Amsterdam', country: 'NL', lat: 52.37, lon: 4.9 },
  { city: 'Lisbon', country: 'PT', lat: 38.72, lon: -9.14 },
  { city: 'Warsaw', country: 'PL', lat: 52.23, lon: 21.01 },
  { city: 'London', country: 'GB', lat: 51.51, lon: -0.13 },
  { city: 'Madrid', country: 'ES', lat: 40.42, lon: -3.7 },
] as const;
const FAR = [
  { city: 'Singapore', country: 'SG', lat: 1.35, lon: 103.82 },
  { city: 'Sao Paulo', country: 'BR', lat: -23.55, lon: -46.63 },
  { city: 'Lagos', country: 'NG', lat: 6.52, lon: 3.38 },
  { city: 'Seattle', country: 'US', lat: 47.61, lon: -122.33 },
] as const;
const AGENTS = ['Mozilla/5.0 (Windows NT 10.0) Firefox/146.0', 'Mozilla/5.0 (Macintosh) Safari/26.1', 'okhttp/5.3 (Android 16)'];

const home = (tenant: string, n: number) => CITIES[(n * 7 + tenant.length) % CITIES.length]!;
const ipOf = (n: number) => `198.51.${(n >> 8) & 255}.${n & 255}`;

type SignIn = Record<string, unknown>;
type Geo = { city: string; country: string; lat: number; lon: number };
const signIn = (tenant: string, n: number, outcome: 'success' | 'failure', geo: Geo = home(tenant, n), ip = ipOf(n)): SignIn => ({
  email: `user${n}@${tenant}.test`,
  ip,
  userAgent: pick(AGENTS),
  outcome,
  method: n % 5 === 0 ? 'passkey' : 'password',
  failure: outcome === 'failure' ? 'bad-password' : null,
  geo,
});

/** One generated "moment": usually one sign-in, sometimes an attack sequence. */
function next(): { tenant: string; events: SignIn[] } {
  const tenant = pick(tenantNames);
  const n = Math.floor(random() * usersPerTenant);
  const r = random();
  if (r < attackShare / 2) {
    const ip = `203.0.113.${Math.floor(random() * 250)}`;
    return { tenant, events: Array.from({ length: 6 }, () => signIn(tenant, n, 'failure', home(tenant, n), ip)) };
  }
  if (r < attackShare) {
    return { tenant, events: [signIn(tenant, n, 'success'), signIn(tenant, n, 'success', pick(FAR), `192.0.2.${Math.floor(random() * 250)}`)] };
  }
  return { tenant, events: [signIn(tenant, n, random() < 0.07 ? 'failure' : 'success')] };
}

let sent = 0;
let accepted = 0;
const statuses = new Map<number, number>();
const latencies: number[] = [];
const started = performance.now();
let tokens = 0;
let lastRefill = performance.now();

async function throttle(n: number) {
  if (rate <= 0) return;
  for (;;) {
    const now = performance.now();
    tokens = Math.min(rate, tokens + ((now - lastRefill) / 1000) * rate);
    lastRefill = now;
    if (tokens >= n) {
      tokens -= n;
      return;
    }
    await new Promise((r) => setTimeout(r, Math.ceil(((n - tokens) / rate) * 1000)));
  }
}

async function worker() {
  const pending = new Map<string, SignIn[]>();
  while (sent < total && Date.now() < deadline) {
    while ([...pending.values()].every((b) => b.length < batchSize)) {
      const { tenant, events } = next();
      pending.set(tenant, [...(pending.get(tenant) ?? []), ...events]);
    }
    const [tenant, events] = [...pending.entries()].find(([, b]) => b.length >= batchSize)!;
    pending.delete(tenant);
    const batch = events.slice(0, Math.min(500, Math.max(1, total - sent)));
    sent += batch.length;
    await throttle(batch.length);
    const t0 = performance.now();
    try {
      const res = await fetch(`${values.url}/v1/signins/batch`, {
        method: 'POST',
        headers: { authorization: `Bearer ${tenants[tenant]}`, 'content-type': 'application/json' },
        body: JSON.stringify({ events: batch }),
      });
      await res.arrayBuffer();
      statuses.set(res.status, (statuses.get(res.status) ?? 0) + 1);
      if (res.status === 202) accepted += batch.length;
      else if (res.status === 429 || res.status === 503) await new Promise((r) => setTimeout(r, 1000 * Number(res.headers.get('retry-after') ?? 1)));
    } catch {
      statuses.set(0, (statuses.get(0) ?? 0) + 1);
    }
    latencies.push(performance.now() - t0);
  }
}

const progress = setInterval(() => {
  if (!values.json) process.stdout.write(`\r${accepted} accepted, ${Math.round(accepted / ((performance.now() - started) / 1000))}/s   `);
}, 1000);
await Promise.all(Array.from({ length: concurrency }, worker));
clearInterval(progress);

const seconds = (performance.now() - started) / 1000;
latencies.sort((a, b) => a - b);
const q = (p: number) => Math.round(latencies[Math.min(latencies.length - 1, Math.floor(p * latencies.length))] ?? 0);
const result = {
  accepted,
  seconds: Number(seconds.toFixed(1)),
  eventsPerSecond: Math.round(accepted / seconds),
  batch: batchSize,
  concurrency,
  requests: Object.fromEntries(statuses),
  batchLatencyMs: { p50: q(0.5), p95: q(0.95), p99: q(0.99) },
};
if (values.json) console.log(JSON.stringify(result));
else console.log(`\n${JSON.stringify(result, null, 2)}`);
