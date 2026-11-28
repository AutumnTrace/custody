import { hostname } from 'node:os';
import type { VerifyPolicy } from '@custody/envelope';
import { kafkaSettings, readServiceSecrets, type KafkaSettings, type ServiceName } from './kafka-client.ts';
import { topicTypes } from './topology.ts';

/**
 * Timing invariants, checked at start-up:
 *
 *  - A record can sit in the producer for at most `deliveryTimeoutMs` before
 *    librdkafka gives up on it, so a genuine record reaches the broker within
 *    deliveryTimeoutMs (+ clock drift) of being signed. maxAgeMs must exceed
 *    that, or a slow broker would get honest events quarantined as stale.
 *  - The dedupe window must cover maxAgeMs + maxFutureMs, so every replay is
 *    either remembered or old enough to be stale (see WindowedDedupe).
 */
export const TIMING = {
  deliveryTimeoutMs: 30_000,
  maxAgeMs: 120_000,
  maxFutureMs: 5_000,
  dedupeRetainMs: 150_000,
} as const;

export function checkTiming(t: Record<keyof typeof TIMING, number> = TIMING): void {
  if (t.maxAgeMs <= t.deliveryTimeoutMs + t.maxFutureMs) {
    throw new Error(`maxAgeMs (${t.maxAgeMs}) must exceed deliveryTimeoutMs + maxFutureMs (${t.deliveryTimeoutMs + t.maxFutureMs})`);
  }
  if (t.dedupeRetainMs < t.maxAgeMs + t.maxFutureMs) {
    throw new Error(`dedupeRetainMs (${t.dedupeRetainMs}) must cover maxAgeMs + maxFutureMs (${t.maxAgeMs + t.maxFutureMs})`);
  }
}

export const verifyPolicy: VerifyPolicy = {
  maxAgeMs: TIMING.maxAgeMs,
  maxFutureMs: TIMING.maxFutureMs,
  topicTypes,
};

export interface SigningSecret {
  kid: string;
  privateKeyPem: string;
}

export interface ServiceSettings<S = Record<string, unknown>> {
  service: Exclude<ServiceName, 'admin'>;
  /** Distinguishes instances of one service: consumer group suffixes, client ids, metrics. */
  instanceId: string;
  httpPort: number;
  kafka: KafkaSettings;
  secrets: S & { signing: SigningSecret };
  postgres: { host: string; port: number; database: string; user: string; password: string } | null;
}

const defaultPorts = { ingest: 4100, detector: 4200, console: 4300 } as const;

export function loadSettings<S>(service: Exclude<ServiceName, 'admin'>): ServiceSettings<S> {
  checkTiming();
  const secrets = readServiceSecrets<S & { signing: SigningSecret; postgres?: { user: string; password: string } }>(service);
  const instanceId = process.env.INSTANCE_ID ?? `${hostname().toLowerCase().replace(/[^a-z0-9-]/g, '-')}-${process.pid}`;
  return {
    service,
    instanceId,
    httpPort: Number(process.env.PORT ?? defaultPorts[service]),
    kafka: kafkaSettings(service, `${service}-${instanceId}`),
    secrets,
    postgres: secrets.postgres
      ? {
          host: process.env.PGHOST ?? '127.0.0.1',
          port: Number(process.env.PGPORT ?? 5432),
          database: process.env.PGDATABASE ?? 'custody',
          user: secrets.postgres.user,
          password: secrets.postgres.password,
        }
      : null,
  };
}
