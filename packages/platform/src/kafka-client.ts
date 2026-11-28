// Kafka connection settings and client construction. No Nest here: the
// command-line tools use this too.
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { KafkaJS } from '@confluentinc/kafka-javascript';

export type ServiceName = 'ingest' | 'detector' | 'console' | 'admin';

export interface KafkaSettings {
  brokers: string[];
  clientId: string;
  username: string;
  password: string;
  caPem: string;
}

export const secretsDir = () => resolve(process.env.SECRETS_DIR ?? '.secrets');

/** Reads `<secrets>/<service>/service.json` (or admin.json), the only secrets a service gets. */
export function readServiceSecrets<T = Record<string, unknown>>(service: ServiceName): T {
  const file = join(secretsDir(), service, service === 'admin' ? 'admin.json' : 'service.json');
  if (!existsSync(file)) throw new Error(`missing ${file}: run "pnpm secrets" (or set SECRETS_DIR)`);
  return JSON.parse(readFileSync(file, 'utf8')) as T;
}

export function readCa(service: ServiceName): string {
  const shared = join(secretsDir(), 'shared', 'ca.pem');
  return readFileSync(existsSync(shared) ? shared : join(secretsDir(), service, 'ca.pem'), 'utf8');
}

export function kafkaSettings(service: ServiceName, clientId: string = service): KafkaSettings {
  const { kafka } = readServiceSecrets<{ kafka: { username: string; password: string } }>(service);
  return {
    brokers: (process.env.KAFKA_BROKERS ?? '127.0.0.1:9094').split(',').map((b) => b.trim()),
    clientId,
    username: kafka.username,
    password: kafka.password,
    caPem: readCa(service),
  };
}

/**
 * SCRAM-SHA-512 over TLS, verifying the broker certificate against our CA and
 * its hostname. Security settings go to librdkafka directly; the kafkaJS
 * block only carries what the KafkaJS-style API needs.
 */
export function createKafka(s: KafkaSettings, logger: KafkaJS.Logger = kafkaLogger(s.clientId)): KafkaJS.Kafka {
  return new KafkaJS.Kafka({
    'security.protocol': 'sasl_ssl',
    'sasl.mechanisms': 'SCRAM-SHA-512',
    'sasl.username': s.username,
    'sasl.password': s.password,
    'ssl.ca.pem': s.caPem,
    'ssl.endpoint.identification.algorithm': 'https',
    kafkaJS: { brokers: s.brokers, clientId: s.clientId, logLevel: KafkaJS.logLevel.WARN, logger },
  });
}

let connecting: Promise<unknown> = Promise.resolve();

/**
 * Connects Kafka clients one at a time within a process. On Linux the
 * console, the only service that started two clients at once (its consumer
 * and its admin client, from parallel Nest bootstrap hooks), died with
 * SIGSEGV in some CI runs while the same build started fine on its own.
 * Every client connect goes through here.
 */
export function connectInTurn<T>(connect: () => Promise<T>): Promise<T> {
  const next = connecting.then(connect, connect);
  connecting = next.catch(() => undefined);
  return next;
}

export type LogSink = (level: 'info' | 'warn' | 'error', message: string) => void;

const defaultSink: LogSink = (level, message) => {
  if (level === 'error') console.error(message);
  else if (level === 'warn') console.warn(message);
};

/** One line per client log entry, instead of the default object dump. */
export function kafkaLogger(name: string, sink: LogSink = defaultSink): KafkaJS.Logger {
  const entry =
    (level: 'info' | 'warn' | 'error') =>
    (message: string, extra?: { fac?: string }) => {
      const firstLine = String(message).split('\n')[0];
      sink(level, `kafka ${name}${extra?.fac ? ` [${extra.fac}]` : ''}: ${firstLine}`);
    };
  const logger = {
    info: entry('info'),
    warn: entry('warn'),
    error: entry('error'),
    debug: () => {},
    namespace: () => logger,
    setLogLevel: () => {},
  } as unknown as KafkaJS.Logger;
  return logger;
}
