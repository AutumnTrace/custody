import { spawnSync } from 'node:child_process';
import { createPrivateKey, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KafkaJS } from '@confluentinc/kafka-javascript';
import { recordKey, seal, sealingAad, signEnvelope, uuidv7 } from '@custody/envelope';
import { createKafka, kafkaLogger, kafkaSettings, secretsDir } from '@custody/platform/kafka-client';
import { TOPIC } from '@custody/platform/topology';
import { describe, expect, it } from 'vitest';
import { run as runAttacks } from '../tools/attack.ts';
import { ConsoleClient, eventually, findEvent, ingest, signIn } from './stack.ts';

const unique = (label: string) => `${label}-${Date.now()}-${randomBytes(3).toString('hex')}@northwind.test`;

describe('hostile records', () => {
  it('end where each scenario says they should', async () => {
    const outcomes = await runAttacks();
    const failed = outcomes.filter((o) => !o.ok).map((o) => `${o.scenario}: expected "${o.expected}", got "${o.observed}"`);
    expect(failed).toEqual([]);
    expect(outcomes.length).toBeGreaterThanOrEqual(13);
  });
});

describe('the broker', () => {
  /** Connects an admin client and reports how the broker answered. */
  async function probe(config: Record<string, unknown>): Promise<string> {
    const settings = kafkaSettings('console', 'probe');
    const messages: string[] = [];
    const kafka = new KafkaJS.Kafka({
      ...config,
      kafkaJS: { brokers: settings.brokers, clientId: 'probe', logger: kafkaLogger('probe', (_l, m) => messages.push(m)) },
    } as KafkaJS.CommonConstructorConfig);
    const admin = kafka.admin();
    try {
      await admin.connect();
      await admin.listTopics({ timeout: 5_000 });
      return 'connected';
    } catch (err) {
      return `${(err as Error).message} | ${messages.join(' | ')}`;
    } finally {
      await admin.disconnect().catch(() => {});
    }
  }

  const ca = () => readFileSync(join(secretsDir(), 'shared', 'ca.pem'), 'utf8');
  const login = () => kafkaSettings('console');

  it('accepts the console principal over TLS with SCRAM', async () => {
    const s = login();
    const answer = await probe({ 'security.protocol': 'sasl_ssl', 'sasl.mechanisms': 'SCRAM-SHA-512', 'sasl.username': s.username, 'sasl.password': s.password, 'ssl.ca.pem': ca() });
    expect(answer).toBe('connected');
  });

  it('refuses a wrong password', async () => {
    const s = login();
    const answer = await probe({ 'security.protocol': 'sasl_ssl', 'sasl.mechanisms': 'SCRAM-SHA-512', 'sasl.username': s.username, 'sasl.password': 'wrong', 'ssl.ca.pem': ca() });
    expect(answer).toMatch(/authentication failed/i);
  });

  it('refuses to talk without TLS', async () => {
    const answer = await probe({ 'security.protocol': 'plaintext' });
    expect(answer).not.toBe('connected');
  });

  it('is not trusted by a client with another CA', async () => {
    // A whole second secrets set: same names, a different CA. (Corrupting our
    // CA's bytes isn't enough: a trust anchor's own signature isn't checked.)
    const s = login();
    const dir = mkdtempSync(join(tmpdir(), 'other-ca-'));
    const made = spawnSync(process.execPath, ['tools/setup.ts', '--out', dir], { encoding: 'utf8' });
    expect(made.status, made.stderr).toBe(0);
    const otherCa = readFileSync(join(dir, 'shared', 'ca.pem'), 'utf8');
    rmSync(dir, { recursive: true, force: true });
    const answer = await probe({ 'security.protocol': 'sasl_ssl', 'sasl.mechanisms': 'SCRAM-SHA-512', 'sasl.username': s.username, 'sasl.password': s.password, 'ssl.ca.pem': otherCa });
    expect(answer).not.toBe('connected');
  });

  it("stamps records with its own clock, whatever time the producer claims", async () => {
    // A valid envelope sent with a record timestamp an hour in the past. Under
    // CreateTime the verifier would see it as produced an hour ahead of the
    // broker and quarantine it as "future"; under LogAppendTime it's accepted.
    const kafka = createKafka(kafkaSettings('ingest', 'it-clock'));
    const producer = kafka.producer();
    await producer.connect();
    const { signing } = JSON.parse(readFileSync(join(secretsDir(), 'ingest', 'service.json'), 'utf8')) as { signing: { kid: string; privateKeyPem: string } };
    const header = { id: uuidv7(), type: 'signin.attempted' as const, tenant: 'northwind', subject: uuidv7() };
    const e = signEnvelope(
      {
        v: 1,
        ...header,
        producer: 'ingest',
        kid: signing.kid,
        ts: new Date().toISOString(),
        data: { outcome: 'success', method: 'sso', failure: null, ipToken: randomBytes(16).toString('base64url'), geo: { country: 'MD', city: 'Chisinau', lat: 47, lon: 28.8 } },
        sealed: seal({ email: 'clock@northwind.test', ip: '192.0.2.1', userAgent: 'it' }, randomBytes(32), sealingAad(header)),
      },
      createPrivateKey(signing.privateKeyPem),
    );
    try {
      await producer.send({ topic: TOPIC.signins, messages: [{ key: recordKey(e), value: JSON.stringify(e), timestamp: String(Date.now() - 3_600_000) }] });
    } finally {
      await producer.disconnect();
    }
    const analyst = await ConsoleClient.as('analyst');
    const row = await findEvent(analyst, e.id, e.subject);
    expect(Math.abs(Date.parse(row.appendedAt) - Date.parse(e.ts))).toBeLessThan(10_000);
  });
});

describe('ingest to detection', () => {
  it('raises brute force for five failures on one account', async () => {
    const email = unique('brute');
    const ids = await ingest('northwind', Array.from({ length: 5 }, () => signIn(email)));
    const analyst = await ConsoleClient.as('analyst');
    const first = await findEvent(analyst, ids[0]!);
    const detection = await eventually(async () => {
      const { body } = await analyst.get<{ items: { rule: string; evidence: string[] }[] }>(`/api/detections?subject=${first.subject}`);
      return body.items.find((d) => d.rule === 'brute-force');
    }, 20_000, 'a brute-force detection');
    expect(detection.evidence.sort()).toEqual([...ids].sort());
  });

  it('raises impossible travel for a success in Singapore minutes after one at home', async () => {
    const email = unique('travel');
    await ingest('northwind', [signIn(email, { outcome: 'success', failure: null })]);
    await new Promise((r) => setTimeout(r, 1_100));
    const [far] = await ingest('northwind', [signIn(email, { outcome: 'success', failure: null, geo: { country: 'SG', city: 'Singapore', lat: 1.35, lon: 103.82 } })]);
    const analyst = await ConsoleClient.as('analyst');
    const row = await findEvent(analyst, far!);
    await eventually(async () => {
      const { body } = await analyst.get<{ items: { rule: string }[] }>(`/api/detections?subject=${row.subject}`);
      return body.items.find((d) => d.rule === 'impossible-travel');
    }, 20_000, 'an impossible-travel detection');
  });

  it('never stores the email or IP in the clear', async () => {
    const email = unique('clear');
    const [id] = await ingest('northwind', [signIn(email, { ip: '198.51.100.201' })]);
    const analyst = await ConsoleClient.as('analyst');
    const row = await findEvent(analyst, id!);
    const wire = JSON.stringify(row);
    expect(wire).not.toContain(email.split('@')[0]);
    expect(wire).not.toContain('198.51.100.201');
    expect(row.sealed).toBe(true);
  });
});

describe('tenants', () => {
  it("can't see or open each other's events", async () => {
    const [id] = await ingest('northwind', [signIn(unique('isolation'))]);
    const northwind = await ConsoleClient.as('investigator', 'northwind');
    await findEvent(northwind, id!);
    const contoso = await ConsoleClient.as('investigator', 'contoso');
    const { body } = await contoso.get<{ items: { id: string }[] }>('/api/events?limit=200');
    expect(body.items.map((e) => e.id)).not.toContain(id);
    const reveal = await contoso.post(`/api/events/${id}/reveal`, { reason: 'cross-tenant probe' });
    expect(reveal.status).toBe(404);
  });
});

describe('reveal and erasure', () => {
  it('audits every reveal, and after erasure nothing can be opened', async () => {
    const email = unique('erase');
    const [id] = await ingest('northwind', [signIn(email, { ip: '198.51.100.77' })]);
    const investigator = await ConsoleClient.as('investigator');
    const officer = await ConsoleClient.as('privacy-officer');
    const analyst = await ConsoleClient.as('analyst');
    const row = await findEvent(investigator, id!);

    expect((await analyst.post(`/api/events/${id}/reveal`, { reason: 'curious analyst' })).status).toBe(403);
    expect((await investigator.post(`/api/events/${id}/reveal`, { reason: 'short' })).status).toBe(400);

    const revealed = await investigator.post<{ auditId: string; pii: { email: string; ip: string } }>(`/api/events/${id}/reveal`, { reason: 'IT-1 erasure test' });
    expect(revealed.status).toBe(200);
    expect(revealed.body.pii).toMatchObject({ email, ip: '198.51.100.77' });
    await eventually(async () => {
      const { body } = await officer.get<{ reveals: { auditId: string; actor: string }[] }>('/api/audit');
      return body.reveals.find((r) => r.auditId === revealed.body.auditId);
    }, 20_000, 'the audit entry');

    expect((await investigator.post(`/api/subjects/${row.subject}/erase`, { ticket: null })).status).toBe(403);
    expect((await officer.post(`/api/subjects/${row.subject}/erase`, { ticket: 'DSR-IT' })).status).toBe(202);
    expect((await officer.post(`/api/subjects/${row.subject}/erase`, { ticket: 'DSR-IT' })).status).toBe(404);

    const after = await investigator.post(`/api/events/${id}/reveal`, { reason: 'IT-1 erasure test' });
    expect(after.status).toBe(410);
    expect((await findEvent(investigator, id!, row.subject)).erased).toBe(true);

    // Once ingest has seen the subject.erased event and dropped its cached
    // key, the same person signing in again becomes a new, unrelated subject.
    // Until then (see README, Limitations) new sign-ins land on the erased
    // pseudonym, sealed under the deleted key: unreadable, not leaked.
    const erasedAt = Date.now();
    const nextSubject = await eventually(async () => {
      const [next] = await ingest('northwind', [signIn(email)]);
      const nextRow = await findEvent(investigator, next!);
      return nextRow.subject !== row.subject ? nextRow.subject : undefined;
    }, 15_000, 'a new subject after erasure');
    expect(nextSubject).not.toBe(row.subject);
    console.log(`ingest picked up the erasure within ${Date.now() - erasedAt} ms`);
  });
});
