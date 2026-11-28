// Hostile records against the running stack, and what the pipeline did with them.
//
// The attacker has what a compromised ingest host would have: the svc-ingest
// Kafka password and ingest's signing key. Some scenarios also bring a key of
// their own. Each scenario writes records, then looks the result up in the
// console (as an investigator) or reads the broker's answer.
//
//   node --conditions=source tools/attack.ts            all scenarios, as a table
//   node --conditions=source tools/attack.ts replay     one scenario
//   node --conditions=source tools/attack.ts --json

import { createPrivateKey, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { KafkaJS } from '@confluentinc/kafka-javascript';
import { recordKey, seal, sealingAad, signEnvelope, uuidv7, type Envelope, type Unsigned } from '@custody/envelope';
import { createKafka, kafkaLogger, kafkaSettings, secretsDir } from '@custody/platform/kafka-client';
import { TOPIC } from '@custody/platform/topology';

const CONSOLE = process.env.CONSOLE_URL ?? 'http://127.0.0.1:4300';
const INGEST = process.env.INGEST_URL ?? 'http://127.0.0.1:4100';

export interface Outcome {
  scenario: string;
  attack: string;
  expected: string;
  observed: string;
  ok: boolean;
}

interface Kit {
  producer: KafkaJS.Producer;
  kafka: KafkaJS.Kafka;
  ingestKey: { kid: string; key: KeyObject };
  session: string;
}

const ingestSecrets = () =>
  JSON.parse(readFileSync(join(secretsDir(), 'ingest', 'service.json'), 'utf8')) as { signing: { kid: string; privateKeyPem: string } };

/** A sign-in as ingest would build it, for a subject nobody has. */
function signIn(kit: Kit, overrides: Partial<Unsigned<'signin.attempted'>> = {}, key = kit.ingestKey): Envelope<'signin.attempted'> {
  const header = { id: uuidv7(), type: 'signin.attempted' as const, tenant: 'northwind', subject: uuidv7() };
  const unsigned: Unsigned<'signin.attempted'> = {
    v: 1,
    ...header,
    producer: 'ingest',
    kid: key.kid,
    ts: new Date().toISOString(),
    data: {
      outcome: 'failure',
      method: 'password',
      failure: 'bad-password',
      ipToken: randomBytes(16).toString('base64url'),
      geo: { country: 'MD', city: 'Chisinau', lat: 47.01, lon: 28.86 },
    },
    sealed: seal({ email: 'mallory@northwind.test', ip: '203.0.113.66', userAgent: 'attack.ts' }, randomBytes(32), sealingAad(header)),
    ...overrides,
  };
  return signEnvelope(unsigned, key.key);
}

async function write(kit: Kit, topic: string, value: string | Buffer, key: string | null): Promise<{ partition: number; offset: string }> {
  const [meta] = await kit.producer.send({ topic, messages: [{ key, value }] });
  return { partition: meta!.partition, offset: String(meta!.baseOffset ?? meta!.offset) };
}

const send = (kit: Kit, e: unknown, key = recordKey(e as Envelope)) => write(kit, TOPIC.signins, JSON.stringify(e), key);

/** Polls the console's quarantine view for a record, by its coordinates. */
async function quarantined(kit: Kit, at: { partition: number; offset: string }, timeoutMs = 15_000): Promise<string> {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    const res = await fetch(`${CONSOLE}/api/quarantine?limit=200`, { headers: { cookie: kit.session } });
    const { items } = (await res.json()) as { items: { topic: string; partition: number; offset: string; reason: string; seenBy: string[] }[] };
    const hit = items.find((i) => i.topic === TOPIC.signins && i.partition === at.partition && i.offset === at.offset);
    if (hit && hit.seenBy.length >= 2) return `quarantined: ${hit.reason} (${hit.seenBy.join(' + ')})`;
    await new Promise((r) => setTimeout(r, 500));
  }
  return 'not quarantined';
}

const brokerError = async (p: Promise<unknown>) => {
  try {
    await p;
    return 'accepted by broker';
  } catch (err) {
    const e = err as { type?: string; code?: number; message?: string };
    return `refused: ${e.type ?? e.message}`;
  }
};

type Scenario = { attack: string; expected: string; run: (kit: Kit) => Promise<string> };

export const scenarios: Record<string, Scenario> = {
  tamper: {
    attack: 'flip a signed failure to a success in transit',
    expected: 'quarantined: bad-signature',
    run: async (kit) => {
      const e = signIn(kit);
      return quarantined(kit, await send(kit, { ...e, data: { ...e.data, outcome: 'success', failure: null } }));
    },
  },
  'forged-kid': {
    attack: "sign with the attacker's key under ingest's kid",
    expected: 'quarantined: bad-signature',
    run: async (kit) => {
      const own = { kid: kit.ingestKey.kid, key: generateKeyPairSync('ed25519').privateKey };
      return quarantined(kit, await send(kit, signIn(kit, {}, own)));
    },
  },
  'unknown-key': {
    attack: "sign with the attacker's own key and kid",
    expected: 'quarantined: unknown-key',
    run: async (kit) => {
      const own = { kid: 'ingest-attacker', key: generateKeyPairSync('ed25519').privateKey };
      return quarantined(kit, await send(kit, signIn(kit, { kid: own.kid }, own)));
    },
  },
  replay: {
    attack: 'write a valid event a second time',
    expected: 'quarantined: replay',
    run: async (kit) => {
      const e = signIn(kit);
      await send(kit, e);
      return quarantined(kit, await send(kit, e));
    },
  },
  stale: {
    attack: 'write an event signed ten minutes ago',
    expected: 'quarantined: stale',
    run: async (kit) => quarantined(kit, await send(kit, signIn(kit, { ts: new Date(Date.now() - 600_000).toISOString() }))),
  },
  future: {
    attack: 'post-date an event by a minute',
    expected: 'quarantined: future',
    run: async (kit) => quarantined(kit, await send(kit, signIn(kit, { ts: new Date(Date.now() + 60_000).toISOString() }))),
  },
  'wrong-type': {
    attack: "use ingest's real key to sign a detection",
    expected: 'quarantined: type-not-allowed',
    run: async (kit) => {
      const unsigned: Unsigned<'detection.raised'> = {
        v: 1,
        id: uuidv7(),
        type: 'detection.raised',
        tenant: 'northwind',
        subject: uuidv7(),
        producer: 'ingest',
        kid: kit.ingestKey.kid,
        ts: new Date().toISOString(),
        data: {
          detectionId: uuidv7(),
          rule: 'brute-force',
          severity: 'medium',
          windowStart: new Date().toISOString(),
          windowEnd: new Date().toISOString(),
          evidence: [uuidv7()],
          summary: 'fabricated',
          metrics: {},
        },
        sealed: null,
      };
      return quarantined(kit, await send(kit, signEnvelope(unsigned, kit.ingestKey.key)));
    },
  },
  'key-mismatch': {
    attack: "route a valid event to another subject's partition key",
    expected: 'quarantined: key-mismatch',
    run: async (kit) => quarantined(kit, await send(kit, signIn(kit), `northwind:${uuidv7()}`)),
  },
  schema: {
    attack: 'sign a payload that breaks the schema',
    expected: 'quarantined: schema',
    run: async (kit) => {
      const e = signIn(kit, { data: { outcome: 'success', method: 'password', failure: 'locked' } as never });
      return quarantined(kit, await send(kit, e));
    },
  },
  malformed: {
    attack: 'write bytes that are not an envelope',
    expected: 'quarantined: malformed',
    run: async (kit) => quarantined(kit, await write(kit, TOPIC.signins, '{"v":1,"type":"signin.attempted","tenant":"northwind"', 'northwind:x')),
  },
  'acl-write': {
    attack: 'write straight to the detections topic',
    expected: 'refused: ERR_TOPIC_AUTHORIZATION_FAILED',
    run: async (kit) => brokerError(kit.producer.send({ topic: TOPIC.detections, messages: [{ key: 'x', value: 'x' }] })),
  },
  'acl-read': {
    attack: 'read sign-ins back with the ingest login',
    expected: 'refused: Topic authorization failed',
    run: async () => {
      // A group under ingest's allowed prefix, so the only thing missing is
      // Read on the topic. The client reports the refusal through its logger
      // and keeps retrying, so the scenario listens there.
      let resolveRefusal: (s: string) => void = () => {};
      const refused = new Promise<string>((r) => (resolveRefusal = r));
      const logger = kafkaLogger('attacker-reader', (_level, message) => {
        const m = /(Topic|Group) authorization failed/i.exec(message);
        if (m) resolveRefusal(`refused: ${m[0]}`);
      });
      const consumer = createKafka(kafkaSettings('ingest', 'attacker-reader'), logger).consumer({
        kafkaJS: { groupId: `ingest.attack-${uuidv7()}`, fromBeginning: true },
      });
      try {
        await consumer.connect();
        await consumer.subscribe({ topics: [TOPIC.signins] });
        void consumer.run({ eachMessage: async () => resolveRefusal('read a record') }).catch((e: Error) => resolveRefusal(`refused: ${e.message}`));
        return await Promise.race([refused, new Promise<string>((r) => setTimeout(() => r('no records and no error in 15 s'), 15_000))]);
      } catch (err) {
        return `refused: ${(err as Error).message}`;
      } finally {
        await consumer.disconnect().catch(() => {});
      }
    },
  },
  'cross-tenant': {
    attack: "post a sign-in for contoso with northwind's API key",
    expected: 'rejected: 400',
    run: async () => {
      const keys = JSON.parse(readFileSync(join(secretsDir(), 'demo', 'tenants.json'), 'utf8')) as Record<string, string>;
      const res = await fetch(`${INGEST}/v1/signins`, {
        method: 'POST',
        headers: { authorization: `Bearer ${keys.northwind}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          tenant: 'contoso',
          email: 'x@contoso.test',
          ip: '203.0.113.1',
          userAgent: 'attack.ts',
          outcome: 'success',
          method: 'password',
          geo: { country: 'MD', city: 'Chisinau', lat: 47, lon: 28.8 },
        }),
      });
      return res.status === 202 ? 'accepted' : `rejected: ${res.status}`;
    },
  },
};

export async function connect(): Promise<Kit> {
  const kafka = createKafka(kafkaSettings('ingest', 'attacker'));
  const producer = kafka.producer({ 'message.timeout.ms': 10_000 } as KafkaJS.ProducerConstructorConfig);
  await producer.connect();
  const { signing } = ingestSecrets();
  const logins = JSON.parse(readFileSync(join(secretsDir(), 'demo', 'logins.json'), 'utf8')) as { email: string; password: string; role: string; tenant: string }[];
  const ivan = logins.find((l) => l.role === 'investigator' && l.tenant === 'northwind')!;
  const res = await fetch(`${CONSOLE}/api/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: ivan.email, password: ivan.password }),
  });
  if (!res.ok) throw new Error(`console login failed: ${res.status}`);
  const session = res.headers.get('set-cookie')!.split(';')[0]!;
  return { kafka, producer, ingestKey: { kid: signing.kid, key: createPrivateKey(signing.privateKeyPem) }, session };
}

export async function run(names: string[] = Object.keys(scenarios)): Promise<Outcome[]> {
  const kit = await connect();
  try {
    return await Promise.all(
      names.map(async (name) => {
        const s = scenarios[name];
        if (!s) throw new Error(`no scenario ${name}`);
        const observed = await s.run(kit);
        return { scenario: name, attack: s.attack, expected: s.expected, observed, ok: observed.startsWith(s.expected) };
      }),
    );
  } finally {
    await kit.producer.disconnect();
  }
}

if (import.meta.main) {
  const args = process.argv.slice(2).filter((a) => !a.startsWith('--'));
  const outcomes = await run(args.length ? args : undefined);
  if (process.argv.includes('--json')) console.log(JSON.stringify(outcomes, null, 2));
  else {
    const w = Math.max(...outcomes.map((o) => o.scenario.length));
    for (const o of outcomes) console.log(`${o.ok ? 'PASS' : 'FAIL'}  ${o.scenario.padEnd(w)}  ${o.attack}\n      ${' '.repeat(w)}  -> ${o.observed}`);
  }
  process.exit(outcomes.every((o) => o.ok) ? 0 : 1);
}
