// Runs a local Kafka broker without Docker, using the secured config that
// tools/setup.ts rendered. Formats the storage on first run, bootstrapping
// the SCRAM users, then starts the broker in the foreground.
//
// Needs a Kafka 4.x distribution (KAFKA_HOME) and Java 17+ (JAVA_HOME or PATH).
// Java is started directly with a wildcard classpath: the Windows .bat
// launchers overflow cmd's 8 KB line limit with Kafka 4's ~110 jars.
//
// Usage: node tools/kafka-native.ts [--reset | --stop]
// The broker's pid goes to .data/kafka.pid, so --stop can end it even when
// this launcher was killed without passing the signal on (Windows does that).

import { spawn, spawnSync, type SpawnOptions } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

export const kafkaHome = process.env.KAFKA_HOME ?? join(homedir(), 'sdk', 'kafka_2.13-4.4.0');
export const java = process.env.JAVA_HOME ? join(process.env.JAVA_HOME, 'bin', 'java') : 'java';

export const mainClass = {
  server: 'kafka.Kafka',
  storage: 'kafka.tools.StorageTool',
  topics: 'org.apache.kafka.tools.TopicCommand',
  acls: 'org.apache.kafka.tools.AclCommand',
  configs: 'org.apache.kafka.tools.ConfigCommand',
  groups: 'org.apache.kafka.tools.consumer.group.ConsumerGroupCommand',
} as const;

export function kafkaJavaArgs(tool: keyof typeof mainClass, args: string[]): string[] {
  const server = tool === 'server';
  return [
    ...(server ? ['-Xmx1G', '-Xms256M', '-XX:+UseG1GC'] : ['-Xmx256M', '-XX:TieredStopAtLevel=1']),
    `-Dlog4j2.configurationFile=${join(kafkaHome, 'config', server ? 'log4j2.yaml' : 'tools-log4j2.yaml')}`,
    `-Dkafka.logs.dir=${resolve('.data/kafka-logs')}`,
    '-cp',
    join(kafkaHome, 'libs', '*'),
    mainClass[tool],
    ...args,
  ];
}

/** Runs a Kafka CLI tool to completion. */
export function kafkaTool(tool: keyof typeof mainClass, args: string[], options: SpawnOptions = {}) {
  return spawnSync(java, kafkaJavaArgs(tool, args), { encoding: 'utf8', ...options });
}

if (import.meta.main) {
  const secrets = resolve(process.env.SECRETS_DIR ?? '.secrets');
  const config = join(secrets, 'broker', 'server.native.properties');
  const dataDir = resolve('.data/kafka');
  if (!existsSync(config)) {
    console.error(`missing ${config}: run "pnpm secrets" first`);
    process.exit(1);
  }
  if (!existsSync(join(kafkaHome, 'libs'))) {
    console.error(`no Kafka distribution at ${kafkaHome}: set KAFKA_HOME`);
    process.exit(1);
  }
  const pidFile = resolve('.data/kafka.pid');
  if (process.argv.includes('--stop')) {
    if (!existsSync(pidFile)) process.exit(0);
    const pid = Number(readFileSync(pidFile, 'utf8'));
    try {
      process.kill(pid);
      console.log(`stopped broker ${pid}`);
    } catch {
      console.log(`broker ${pid} was not running`);
    }
    rmSync(pidFile, { force: true });
    process.exit(0);
  }
  if (process.argv.includes('--reset')) rmSync(dataDir, { recursive: true, force: true });
  mkdirSync(resolve('.data/kafka-logs'), { recursive: true });

  if (!existsSync(join(dataDir, 'meta.properties'))) {
    const clusterId = readFileSync(join(secrets, 'broker', 'cluster-id'), 'utf8').trim();
    const scram = readFileSync(join(secrets, 'broker', 'scram.txt'), 'utf8').trim().split('\n');
    const formatted = kafkaTool('storage', ['format', '-t', clusterId, '-c', config, ...scram.flatMap((s) => ['--add-scram', s])], {
      stdio: 'inherit',
    });
    if (formatted.status !== 0) process.exit(formatted.status ?? 1);
  }

  const broker = spawn(java, kafkaJavaArgs('server', [config]), { stdio: 'inherit' });
  writeFileSync(pidFile, String(broker.pid));
  const stop = () => broker.kill();
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  broker.on('exit', (code) => {
    rmSync(pidFile, { force: true });
    process.exit(code ?? 0);
  });
}
