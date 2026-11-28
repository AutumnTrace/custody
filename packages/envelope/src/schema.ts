import { z } from 'zod';

export const EVENT_TYPES = ['signin.attempted', 'detection.raised', 'subject.erased', 'pii.revealed'] as const;
export type EventType = (typeof EVENT_TYPES)[number];

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ISO_MS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export const eventId = z.string().regex(UUID, 'expected a lowercase UUID');
export const isoTime = z
  .string()
  .regex(ISO_MS, 'expected an ISO-8601 UTC time with milliseconds')
  .refine((s) => !Number.isNaN(Date.parse(s)), 'not a real date');
export const slug = z.string().regex(/^[a-z][a-z0-9-]{1,31}$/, 'expected a lowercase slug');
const b64url = z.string().regex(/^[A-Za-z0-9_-]+$/, 'expected base64url');

// ------------------------------------------------------------------ payloads

/** Clear fields of a sign-in attempt: enough to detect on, nothing that names a person. */
export const SignInData = z
  .strictObject({
    outcome: z.enum(['success', 'failure']),
    method: z.enum(['password', 'passkey', 'sso']),
    failure: z.enum(['bad-password', 'unknown-user', 'mfa-failed', 'locked']).nullable(),
    /** HMAC of the source IP under the ingest pepper: groups by IP without revealing it. */
    ipToken: b64url.length(22),
    geo: z.strictObject({
      country: z.string().regex(/^[A-Z]{2}$/),
      city: z.string().min(1).max(64),
      lat: z.number().min(-90).max(90),
      lon: z.number().min(-180).max(180),
    }),
  })
  .refine((d) => (d.outcome === 'failure') === (d.failure !== null), {
    message: 'failure is set exactly when outcome is failure',
    path: ['failure'],
  });
export type SignInData = z.infer<typeof SignInData>;

/** Personal fields of a sign-in attempt. Only ever stored sealed. */
export const SignInPii = z.strictObject({
  email: z.email().max(254),
  ip: z.union([z.ipv4(), z.ipv6()]),
  userAgent: z.string().max(512),
});
export type SignInPii = z.infer<typeof SignInPii>;

export const DetectionData = z.strictObject({
  /**
   * Deterministic (rule, tenant, subject, first evidence): a detection that is
   * emitted again after a crash gets a new envelope id, which keeps replay
   * detection honest, but the same detectionId, so the read model keeps one.
   */
  detectionId: eventId,
  rule: z.enum(['brute-force', 'impossible-travel']),
  severity: z.enum(['medium', 'high']),
  windowStart: isoTime,
  windowEnd: isoTime,
  evidence: z.array(eventId).min(1).max(100),
  summary: z.string().max(200),
  metrics: z.record(z.string().max(32), z.number()),
});
export type DetectionData = z.infer<typeof DetectionData>;

export const ErasureData = z.strictObject({
  requestedBy: z.string().max(254),
  ticket: z.string().max(64).nullable(),
});
export type ErasureData = z.infer<typeof ErasureData>;

export const RevealData = z.strictObject({
  /** Idempotency key: one reveal, one audit row, however often it's published. */
  auditId: eventId,
  /** The sign-in whose sealed fields were opened. */
  eventId,
  actor: z.string().max(254),
  role: z.string().max(32),
  reason: z.string().min(8).max(200),
});
export type RevealData = z.infer<typeof RevealData>;

export interface DataByType {
  'signin.attempted': SignInData;
  'detection.raised': DetectionData;
  'subject.erased': ErasureData;
  'pii.revealed': RevealData;
}

export const dataSchemas = {
  'signin.attempted': SignInData,
  'detection.raised': DetectionData,
  'subject.erased': ErasureData,
  'pii.revealed': RevealData,
} as const satisfies Record<EventType, z.ZodType>;

/** Event types that must carry a sealed block, and the schema of what's inside it. */
export const sealedSchemas: Partial<Record<EventType, z.ZodType>> = {
  'signin.attempted': SignInPii,
};

// ------------------------------------------------------------------ envelope

export const Sealed = z.strictObject({
  alg: z.literal('A256GCM'),
  iv: b64url.length(16),
  ct: b64url.max(4096),
  tag: b64url.length(22),
});
export type Sealed = z.infer<typeof Sealed>;

/**
 * The outer shape, checked before the signature. `data` stays unknown here on
 * purpose: payloads are only parsed after the signature says who wrote them.
 */
export const EnvelopeHeader = z.strictObject({
  v: z.literal(1),
  id: eventId,
  type: z.enum(EVENT_TYPES),
  tenant: slug,
  subject: eventId,
  producer: slug,
  kid: z.string().min(1).max(64),
  ts: isoTime,
  data: z.unknown(),
  sealed: Sealed.nullable(),
  sig: b64url.length(86),
});

export interface Envelope<T extends EventType = EventType> {
  v: 1;
  id: string;
  type: T;
  tenant: string;
  /** Pseudonym of the person the event is about; meaningless outside the vault. */
  subject: string;
  producer: string;
  kid: string;
  ts: string;
  data: DataByType[T];
  sealed: Sealed | null;
  sig: string;
}

export type Unsigned<T extends EventType = EventType> = Omit<Envelope<T>, 'sig'>;

/** Kafka record key for an envelope. Keeps a subject's events on one partition, in order. */
export const recordKey = (e: { tenant: string; subject: string }) => `${e.tenant}:${e.subject}`;
