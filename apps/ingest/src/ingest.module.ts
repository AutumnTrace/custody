import {
  BadRequestException,
  Body,
  Controller,
  Headers,
  HttpCode,
  Inject,
  Injectable,
  Logger,
  Module,
  Post,
  type BeforeApplicationShutdown,
  type OnApplicationBootstrap,
} from '@nestjs/common';
import type { KafkaJS } from '@confluentinc/kafka-javascript';
import { WindowedDedupe } from '@custody/envelope';
import {
  GROUP,
  KAFKA,
  KeyWrapper,
  Metrics,
  Pepper,
  PG_POOL,
  PlatformModule,
  Readiness,
  SETTINGS,
  SubjectVault,
  TIMING,
  TOPIC,
  TrustStore,
  VerifiedWorker,
  verifyPolicy,
  type ServiceSettings,
} from '@custody/platform';
import type pg from 'pg';
import type { z } from 'zod';
import { SignInBatch, SignInRequest, SignInService } from './signins.ts';
import { TenantKeys, TenantRateLimit } from './tenants.ts';

export interface IngestSecrets {
  kek: string;
  pepper: string;
  tenants: Record<string, string>;
}

function parse<S extends z.ZodType>(schema: S, body: unknown): z.infer<S> {
  const result = schema.safeParse(body);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new BadRequestException(`${issue?.path.join('.') || 'body'}: ${issue?.message}`);
  }
  return result.data;
}

@Controller('v1')
class SignInController {
  constructor(
    private readonly signins: SignInService,
    private readonly tenants: TenantKeys,
    private readonly limit: TenantRateLimit,
  ) {}

  @Post('signins')
  @HttpCode(202)
  async one(@Headers('authorization') auth: string | undefined, @Body() body: unknown) {
    const tenant = this.tenants.authenticate(auth);
    const req = parse(SignInRequest, body);
    this.limit.take(tenant, 1);
    const [id] = await this.signins.accept(tenant, [req]);
    return { id };
  }

  @Post('signins/batch')
  @HttpCode(202)
  async batch(@Headers('authorization') auth: string | undefined, @Body() body: unknown) {
    const tenant = this.tenants.authenticate(auth);
    const { events } = parse(SignInBatch, body);
    this.limit.take(tenant, events.length);
    return { ids: await this.signins.accept(tenant, events) };
  }
}

/**
 * Evicts cached data keys when the console erases a subject. Each instance
 * reads every erasure (its own consumer group, from the latest offset):
 * a cache is per instance, so a shared group would leave most of them stale.
 */
@Injectable()
class ErasureListener implements OnApplicationBootstrap, BeforeApplicationShutdown {
  private readonly log = new Logger(ErasureListener.name);
  private readonly worker: VerifiedWorker;

  constructor(
    @Inject(KAFKA) kafka: KafkaJS.Kafka,
    @Inject(SETTINGS) settings: ServiceSettings,
    trust: TrustStore,
    metrics: Metrics,
    private readonly vault: SubjectVault,
    private readonly readiness: Readiness,
  ) {
    const assigned = readiness.waitFor('erasure-listener');
    this.worker = new VerifiedWorker(
      kafka,
      {
        groupId: `${GROUP.ingest}cache.${settings.instanceId}`,
        topics: [TOPIC.erasures],
        fromBeginning: false,
        trust: () => trust.current,
        dedupe: new WindowedDedupe(TIMING.dedupeRetainMs, verifyPolicy),
        // Ingest may not write to the quarantine topic; rejections are counted in metrics.
        quarantine: null,
        onAssign: () => assigned(),
        handle: async ({ accepted }) => {
          for (const { envelope } of accepted) {
            this.vault.evict(envelope.tenant, envelope.subject);
            this.log.log(`evicted key cache for ${envelope.tenant}:${envelope.subject}`);
          }
        },
        batchSize: 100,
        concurrency: 1,
      },
      metrics,
    );
  }

  async onApplicationBootstrap() {
    await this.worker.start();
  }

  async beforeApplicationShutdown() {
    await this.worker.stop();
  }
}

@Module({
  imports: [PlatformModule.forService('ingest')],
  controllers: [SignInController],
  providers: [
    SignInService,
    ErasureListener,
    {
      provide: TenantKeys,
      inject: [SETTINGS],
      useFactory: (s: ServiceSettings<IngestSecrets>) => new TenantKeys(s.secrets.tenants),
    },
    {
      provide: TenantRateLimit,
      useFactory: () => new TenantRateLimit(Number(process.env.INGEST_RATE ?? 20_000), Number(process.env.INGEST_BURST ?? 40_000)),
    },
    { provide: Pepper, inject: [SETTINGS], useFactory: (s: ServiceSettings<IngestSecrets>) => new Pepper(s.secrets.pepper) },
    {
      provide: SubjectVault,
      inject: [SETTINGS, PG_POOL],
      useFactory: (s: ServiceSettings<IngestSecrets>, pool: pg.Pool) => new SubjectVault(pool, new KeyWrapper(s.secrets.kek)),
    },
  ],
})
export class IngestModule {}
