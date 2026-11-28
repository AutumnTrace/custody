import {
  Controller,
  Get,
  Inject,
  Injectable,
  Logger,
  Module,
  type BeforeApplicationShutdown,
  type OnApplicationBootstrap,
} from '@nestjs/common';
import type { KafkaJS } from '@confluentinc/kafka-javascript';
import { uuidv7, WindowedDedupe, type Envelope } from '@custody/envelope';
import {
  EnvelopeProducer,
  GROUP,
  KAFKA,
  Metrics,
  PlatformModule,
  QuarantineReporter,
  Readiness,
  SETTINGS,
  TIMING,
  TOPIC,
  TrustStore,
  VerifiedWorker,
  verifyPolicy,
  type ServiceSettings,
} from '@custody/platform';
import { Counter } from 'prom-client';
import { DEFAULT_RULES, DetectionState } from './rules.ts';

/**
 * Reads sign-ins in the `detector` group, keeps rule state per owned
 * partition, and emits signed detections. State lives in memory with its
 * partition: when a partition is revoked its state goes with it, and the new
 * owner starts fresh (see README, "Limitations").
 */
@Injectable()
export class DetectorService implements OnApplicationBootstrap, BeforeApplicationShutdown {
  private readonly log = new Logger(DetectorService.name);
  readonly worker: VerifiedWorker;
  private readonly states = new Map<number, DetectionState>();
  private readonly detections: Counter<'rule'>;
  private sweeper: NodeJS.Timeout | undefined;

  constructor(
    @Inject(KAFKA) kafka: KafkaJS.Kafka,
    @Inject(SETTINGS) private readonly settings: ServiceSettings,
    private readonly producer: EnvelopeProducer,
    trust: TrustStore,
    metrics: Metrics,
    readiness: Readiness,
  ) {
    this.detections = new Counter({
      name: 'custody_detections_total',
      help: 'Detections emitted, by rule.',
      labelNames: ['rule'] as const,
      registers: [metrics.registry],
    });
    const assigned = readiness.waitFor('detector');
    this.worker = new VerifiedWorker(
      kafka,
      {
        groupId: GROUP.detector,
        topics: [TOPIC.signins],
        fromBeginning: true,
        trust: () => trust.current,
        dedupe: new WindowedDedupe(TIMING.dedupeRetainMs, verifyPolicy),
        quarantine: new QuarantineReporter(producer.producer, 'detector'),
        onAssign: (ps) => {
          assigned();
          this.log.log(`assigned ${ps.map((p) => p.partition).join(',')}`);
        },
        onRevoke: (ps) => {
          for (const { partition } of ps) this.states.delete(partition);
          this.log.log(`revoked ${ps.map((p) => p.partition).join(',')}`);
        },
        handle: async ({ partition, accepted }) => {
          let state = this.states.get(partition);
          if (!state) this.states.set(partition, (state = new DetectionState(DEFAULT_RULES)));
          const out: Envelope[] = [];
          for (const { envelope } of accepted) {
            if (envelope.type !== 'signin.attempted') continue;
            for (const d of state.apply(envelope as Envelope<'signin.attempted'>)) {
              out.push(this.producer.sign({ id: uuidv7(), type: 'detection.raised', tenant: d.tenant, subject: d.subject, data: d.data }));
              this.detections.inc({ rule: d.data.rule });
            }
          }
          await this.producer.send(TOPIC.detections, out);
        },
        batchSize: Number(process.env.DETECTOR_BATCH ?? 500),
      },
      metrics,
    );
  }

  async onApplicationBootstrap() {
    await this.worker.start();
    this.sweeper = setInterval(() => {
      const now = Date.now();
      for (const s of this.states.values()) s.sweep(now);
    }, 60_000).unref();
  }

  async beforeApplicationShutdown() {
    clearInterval(this.sweeper);
    await this.worker.stop();
  }

  status() {
    return {
      instance: this.settings.instanceId,
      owned: this.worker.owned(),
      subjects: [...this.states.values()].reduce((n, s) => n + s.size, 0),
    };
  }
}

@Controller()
class StatusController {
  constructor(private readonly detector: DetectorService) {}

  @Get('status')
  status() {
    return this.detector.status();
  }
}

@Module({
  imports: [PlatformModule.forService('detector')],
  controllers: [StatusController],
  providers: [DetectorService],
})
export class DetectorModule {}
