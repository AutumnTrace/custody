import {
  Controller,
  Get,
  Header,
  Inject,
  Injectable,
  Module,
  ServiceUnavailableException,
  type DynamicModule,
  type OnApplicationShutdown,
  type OnModuleInit,
} from '@nestjs/common';
import type { KafkaJS } from '@confluentinc/kafka-javascript';
import pg from 'pg';
import { EnvelopeProducer } from './kafka.ts';
import { createKafka, type ServiceName } from './kafka-client.ts';
import { Metrics } from './metrics.ts';
import { loadSettings, type ServiceSettings } from './settings.ts';
import { TrustStore } from './trust-store.ts';

export const SETTINGS = Symbol('SETTINGS');
export const KAFKA = Symbol('KAFKA');
export const PG_POOL = Symbol('PG_POOL');

/** Flipped by each app once its consumers are running; drives /readyz. */
@Injectable()
export class Readiness {
  private readonly pending = new Set<string>();
  private started = false;

  waitFor(name: string): () => void {
    this.pending.add(name);
    return () => {
      this.pending.delete(name);
    };
  }

  markStarted(): void {
    this.started = true;
  }

  get ready(): boolean {
    return this.started && this.pending.size === 0;
  }

  get waiting(): string[] {
    return [...this.pending];
  }
}

@Controller()
class HealthController {
  constructor(
    @Inject(SETTINGS) private readonly settings: ServiceSettings,
    private readonly readiness: Readiness,
    private readonly metrics: Metrics,
  ) {}

  @Get('healthz')
  health() {
    return { ok: true, service: this.settings.service, instance: this.settings.instanceId };
  }

  @Get('readyz')
  ready() {
    if (!this.readiness.ready) throw new ServiceUnavailableException({ ready: false, waiting: this.readiness.waiting });
    return { ready: true };
  }

  @Get('metrics')
  @Header('content-type', 'text/plain; version=0.0.4')
  async scrape() {
    return this.metrics.registry.metrics();
  }
}

@Injectable()
class PlatformLifecycle implements OnModuleInit, OnApplicationShutdown {
  constructor(
    private readonly producer: EnvelopeProducer,
    private readonly trust: TrustStore,
    @Inject(PG_POOL) private readonly pool: pg.Pool | null,
  ) {}

  async onModuleInit() {
    await this.producer.connect();
  }

  async onApplicationShutdown() {
    // Apps stop their consumers in beforeApplicationShutdown, so by now
    // nothing else is producing: flush and close.
    await this.producer.disconnect();
    this.trust.close();
    await this.pool?.end();
  }
}

/**
 * Everything a service needs to take part: its settings and secrets, an
 * authenticated Kafka client, a producer that signs with the service's key,
 * the trust registry, metrics, health endpoints and (optionally) Postgres.
 */
@Module({})
export class PlatformModule {
  static forService(service: Exclude<ServiceName, 'admin'>): DynamicModule {
    const settings = loadSettings(service);
    return {
      module: PlatformModule,
      global: true,
      controllers: [HealthController],
      providers: [
        { provide: SETTINGS, useValue: settings },
        { provide: Metrics, useValue: new Metrics({ service, instance: settings.instanceId }) },
        { provide: KAFKA, useFactory: (): KafkaJS.Kafka => createKafka(settings.kafka) },
        {
          provide: EnvelopeProducer,
          inject: [KAFKA, Metrics],
          useFactory: (kafka: KafkaJS.Kafka, metrics: Metrics) => new EnvelopeProducer(kafka, service, settings.secrets.signing, metrics),
        },
        { provide: TrustStore, useFactory: () => new TrustStore() },
        {
          provide: PG_POOL,
          useFactory: () => (settings.postgres ? new pg.Pool({ ...settings.postgres, max: Number(process.env.PG_POOL_MAX ?? 10) }) : null),
        },
        Readiness,
        PlatformLifecycle,
      ],
      exports: [SETTINGS, Metrics, KAFKA, EnvelopeProducer, TrustStore, PG_POOL, Readiness],
    };
  }
}
