// Creates the topics and ACLs from packages/platform/src/topology.ts, as the
// Kafka admin principal. Safe to re-run: existing topics are checked, not
// recreated, and adding an ACL that exists is a no-op.
//
// Topics go through the Node admin client. ACLs go through Kafka's own
// AclCommand, because the Confluent client has no ACL API.
//
// Usage: node --conditions=source tools/provision.ts

import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createKafka, kafkaSettings } from '@custody/platform/kafka-client';
import { ACLS, TOPICS, type AclRule } from '@custody/platform/topology';
import { kafkaJavaArgs, java } from './kafka-native.ts';

const settings = kafkaSettings('admin', 'custody-provision');

// ------------------------------------------------------------------ topics
const admin = createKafka(settings).admin();
await admin.connect();
try {
  const existing = new Set(await admin.listTopics());
  const missing = TOPICS.filter((t) => !existing.has(t.name));
  if (missing.length > 0) {
    await admin.createTopics({
      topics: missing.map((t) => ({
        topic: t.name,
        numPartitions: t.partitions,
        replicationFactor: 1,
        configEntries: Object.entries(t.config).map(([name, value]) => ({ name, value })),
      })),
    });
  }
  // Newly created topics take a moment to show up in metadata on a fresh cluster.
  const fetchMetadata = async () => {
    for (let attempt = 1; ; attempt++) {
      try {
        return await admin.fetchTopicMetadata({ topics: TOPICS.map((t) => t.name) });
      } catch (err) {
        if (attempt >= 30 || (err as { type?: string }).type !== 'ERR_UNKNOWN_TOPIC_OR_PART') throw err;
        await new Promise((r) => setTimeout(r, 500));
      }
    }
  };
  const topics = await fetchMetadata();
  for (const spec of TOPICS) {
    const meta = topics.find((t) => t.name === spec.name);
    const count = meta?.partitions.length ?? 0;
    const state = missing.includes(spec) ? 'created' : 'exists';
    console.log(`topic ${spec.name.padEnd(18)} ${String(count).padStart(2)} partitions  ${state}`);
    if (count !== spec.partitions) throw new Error(`${spec.name} has ${count} partitions, topology says ${spec.partitions}`);
  }
} finally {
  await admin.disconnect();
}

// ------------------------------------------------------------------ ACLs
// One AclCommand run per (principal, operations, resource type, pattern),
// started in parallel: each run is a JVM start-up.
const dir = mkdtempSync(join(tmpdir(), 'custody-provision-'));
const props = join(dir, 'admin.properties');
writeFileSync(
  props,
  [
    'security.protocol=SASL_SSL',
    'sasl.mechanism=SCRAM-SHA-512',
    `sasl.jaas.config=org.apache.kafka.common.security.scram.ScramLoginModule required username="${settings.username}" password="${settings.password}";`,
    'ssl.truststore.type=PEM',
    `ssl.truststore.certificates=${settings.caPem.trim().replaceAll('\n', '\\n')}`,
    '',
  ].join('\n'),
  { mode: 0o600 },
);

const batches = new Map<string, AclRule[]>();
for (const rule of ACLS) {
  const k = [rule.principal, rule.operations.join('+'), rule.resource.type, rule.resource.prefixed ? 'prefixed' : 'literal'].join('|');
  batches.set(k, [...(batches.get(k) ?? []), rule]);
}

const run = (tool: 'acls' | 'configs', args: string[]) =>
  new Promise<{ code: number; output: string }>((done) => {
    const child = spawn(java, kafkaJavaArgs(tool, args), { stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.on('data', (d) => (output += d));
    child.stderr.on('data', (d) => (output += d));
    child.on('close', (code) => done({ code: code ?? 1, output }));
  });

const connection = ['--bootstrap-server', settings.brokers.join(','), '--command-config', props];

try {
  // ---------------------------------------------------------------- topic configs
  // Brings existing topics in line with the topology: spec keys are set, and
  // keys set on a topic that the spec no longer has go back to the default.
  const configs = await Promise.all(
    TOPICS.map(async (spec) => {
      const described = await run('configs', [...connection, '--describe', '--entity-type', 'topics', '--entity-name', spec.name]);
      if (described.code !== 0) return { code: described.code, output: described.output, line: '' };
      const current = new Map([...described.output.matchAll(/^\s+([a-z.]+)=(\S*) sensitive=/gm)].map((m) => [m[1]!, m[2]!]));
      const add = Object.entries(spec.config).filter(([k, v]) => current.get(k) !== v);
      const drop = [...current.keys()].filter((k) => !(k in spec.config));
      if (add.length === 0 && drop.length === 0) return { code: 0, output: '', line: `config ${spec.name.padEnd(18)} up to date` };
      const altered = await run('configs', [
        ...connection,
        '--alter',
        '--entity-type',
        'topics',
        '--entity-name',
        spec.name,
        ...(add.length ? ['--add-config', add.map(([k, v]) => `${k}=${v}`).join(',')] : []),
        ...(drop.length ? ['--delete-config', drop.join(',')] : []),
      ]);
      const change = [...add.map(([k, v]) => `${k}=${v}`), ...drop.map((k) => `-${k}`)].join(' ');
      return { code: altered.code, output: altered.output, line: `config ${spec.name.padEnd(18)} ${change}` };
    }),
  );
  for (const c of configs) if (c.line) console.log(c.line);
  if (configs.some((c) => c.code !== 0)) {
    for (const c of configs.filter((c) => c.code !== 0)) console.error(c.output);
    process.exit(1);
  }

  const results = await Promise.all(
    [...batches.values()].map(async (rules) => {
      const [first] = rules as [AclRule];
      const args = [
        ...connection,
        '--add',
        '--allow-principal',
        `User:${first.principal}`,
        ...first.operations.flatMap((op) => ['--operation', op]),
        ...rules.flatMap((r) => [`--${r.resource.type}`, r.resource.name]),
        ...(first.resource.prefixed ? ['--resource-pattern-type', 'prefixed'] : []),
      ];
      const { code, output } = await run('acls', args);
      const names = rules.map((r) => r.resource.name + (r.resource.prefixed ? '*' : '')).join(', ');
      return { code, output, line: `acl   ${first.principal.padEnd(13)} ${first.operations.join(',').padEnd(19)} ${first.resource.type} ${names}` };
    }),
  );
  for (const r of results) console.log(r.line);
  const failed = results.filter((r) => r.code !== 0);
  if (failed.length > 0) {
    for (const f of failed) console.error(f.output);
    process.exit(1);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
