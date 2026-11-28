import { HttpException, HttpStatus, Injectable, Logger } from '@nestjs/common';
import { SignInData, seal, sealingAad, uuidv7, type Envelope } from '@custody/envelope';
import { EnvelopeProducer, isQueueFull, Pepper, SubjectVault, TOPIC } from '@custody/platform';
import { z } from 'zod';

export const SignInRequest = z.strictObject({
  email: z.email().max(254),
  ip: z.union([z.ipv4(), z.ipv6()]),
  userAgent: z.string().max(512),
  outcome: z.enum(['success', 'failure']),
  method: z.enum(['password', 'passkey', 'sso']),
  failure: z.enum(['bad-password', 'unknown-user', 'mfa-failed', 'locked']).nullable().default(null),
  geo: z.strictObject({
    country: z.string().regex(/^[A-Z]{2}$/),
    city: z.string().min(1).max(64),
    lat: z.number().min(-90).max(90),
    lon: z.number().min(-180).max(180),
  }),
});
export type SignInRequest = z.infer<typeof SignInRequest>;

export const SignInBatch = z.strictObject({ events: z.array(SignInRequest).min(1).max(500) });

/**
 * Turns a sign-in report into an envelope nobody downstream can read a
 * person from: the email becomes a vault pseudonym, the IP a keyed hash, and
 * email, IP and user agent are sealed under the subject's own data key.
 */
@Injectable()
export class SignInService {
  private readonly log = new Logger(SignInService.name);

  constructor(
    private readonly vault: SubjectVault,
    private readonly pepper: Pepper,
    private readonly producer: EnvelopeProducer,
  ) {}

  async build(tenant: string, req: SignInRequest): Promise<Envelope<'signin.attempted'>> {
    const data = SignInData.parse({
      outcome: req.outcome,
      method: req.method,
      failure: req.outcome === 'failure' ? (req.failure ?? 'bad-password') : null,
      ipToken: this.pepper.ip(tenant, req.ip),
      geo: req.geo,
    });
    const { subject, dek } = await this.vault.resolve(tenant, this.pepper.email(tenant, req.email));
    const header = { id: uuidv7(), type: 'signin.attempted' as const, tenant, subject };
    const sealed = seal({ email: req.email, ip: req.ip, userAgent: req.userAgent }, dek, sealingAad(header));
    return this.producer.sign({ ...header, data, sealed });
  }

  async accept(tenant: string, requests: SignInRequest[]): Promise<string[]> {
    const envelopes = await Promise.all(requests.map((r) => this.build(tenant, r)));
    try {
      await this.producer.send(TOPIC.signins, envelopes);
    } catch (err) {
      // Back-pressure, not failure: the client should retry the whole batch.
      // Envelope ids are fresh per attempt, so a retry is never a replay.
      if (isQueueFull(err)) throw new HttpException({ statusCode: 503, message: 'producer queue full', retryAfter: 1 }, HttpStatus.SERVICE_UNAVAILABLE);
      this.log.error(`produce failed: ${(err as Error).message}`);
      throw new HttpException({ statusCode: 503, message: 'could not write to Kafka', retryAfter: 2 }, HttpStatus.SERVICE_UNAVAILABLE);
    }
    return envelopes.map((e) => e.id);
  }
}
