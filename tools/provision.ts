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
  const topics = await admin.fetchTopicMetadata({ topics: TOPICS.map((t) => t.name) });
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

const run = (args: string[]) =>
  new Promise<{ code: number; output: string }>((done) => {
    const child = spawn(java, kafkaJavaArgs('acls', args), { stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    child.stdout.on('data', (d) => (output += d));
    child.stderr.on('data', (d) => (output += d));
    child.on('close', (code) => done({ code: code ?? 1, output }));
  });

try {
  const results = await Promise.all(
    [...batches.values()].map(async (rules) => {
      const [first] = rules as [AclRule];
      const args = [
        '--bootstrap-server',
        settings.brokers.join(','),
        '--command-config',
        props,
        '--add',
        '--allow-principal',
        `User:${first.principal}`,
        ...first.operations.flatMap((op) => ['--operation', op]),
        ...rules.flatMap((r) => [`--${r.resource.type}`, r.resource.name]),
        ...(first.resource.prefixed ? ['--resource-pattern-type', 'prefixed'] : []),
      ];
      const { code, output } = await run(args);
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
