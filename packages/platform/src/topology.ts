// Topics, consumer groups and ACLs: the one place they are defined.
// tools/provision.ts applies this to a cluster; services import the names.
import type { EventType, VerifyPolicy } from '@custody/envelope';

export const TOPIC = {
  signins: 'signin.events',
  detections: 'detections',
  erasures: 'control.erasures',
  audit: 'audit.access',
  quarantine: 'quarantine',
} as const;

export const GROUP = {
  detector: 'detector',
  /** Prefix: each console instance's projector shares one group. */
  console: 'console.',
  consoleProjector: 'console.projector',
  /** Prefix: each ingest instance reads erasures in a group of its own. */
  ingest: 'ingest.',
} as const;

const days = (n: number) => String(n * 86_400_000);

export interface TopicSpec {
  name: string;
  partitions: number;
  types: readonly EventType[];
  config: Record<string, string>;
}

/**
 * Every enveloped topic uses LogAppendTime: the broker overwrites the record
 * timestamp when it appends, and the verifier uses that time as the clock a
 * producer can't set (freshness, key validity windows).
 */
export const TOPICS: readonly TopicSpec[] = [
  {
    name: TOPIC.signins,
    partitions: 12,
    types: ['signin.attempted'],
    // No max.message.bytes here: Kafka applies it to a whole compressed
    // producer batch, not to one record, and capping it at 64 KiB got busy
    // batches refused. The verifier enforces the 64 KiB limit per record.
    config: { 'message.timestamp.type': 'LogAppendTime', 'retention.ms': days(7) },
  },
  {
    name: TOPIC.detections,
    partitions: 6,
    types: ['detection.raised'],
    config: { 'message.timestamp.type': 'LogAppendTime', 'retention.ms': days(30) },
  },
  {
    name: TOPIC.erasures,
    partitions: 3,
    types: ['subject.erased'],
    config: { 'message.timestamp.type': 'LogAppendTime', 'retention.ms': days(30) },
  },
  {
    name: TOPIC.audit,
    partitions: 3,
    types: ['pii.revealed'],
    config: { 'message.timestamp.type': 'LogAppendTime', 'retention.ms': days(365) },
  },
  {
    // Quarantine reports aren't envelopes: they hold the raw bytes of records
    // that failed verification, and every reader treats them as untrusted.
    name: TOPIC.quarantine,
    partitions: 3,
    types: [],
    config: { 'retention.ms': days(30) },
  },
];

export const topicTypes: VerifyPolicy['topicTypes'] = Object.fromEntries(TOPICS.map((t) => [t.name, t.types]));

export type Operation = 'Read' | 'Write' | 'Describe';
export interface AclRule {
  principal: string;
  operations: Operation[];
  resource: { type: 'topic' | 'group'; name: string; prefixed?: boolean };
}

const rule = (principal: string, operations: Operation[], type: 'topic' | 'group', name: string, prefixed = false): AclRule => ({
  principal,
  operations,
  resource: { type, name, prefixed },
});

/**
 * Least privilege per service. The broker denies everything else
 * (allow.everyone.if.no.acl.found=false), so a stolen ingest password can
 * write sign-ins but can't write detections, read sign-ins back, or touch
 * the audit log.
 */
export const ACLS: readonly AclRule[] = [
  rule('svc-ingest', ['Write', 'Describe'], 'topic', TOPIC.signins),
  rule('svc-ingest', ['Read', 'Describe'], 'topic', TOPIC.erasures),
  rule('svc-ingest', ['Read'], 'group', GROUP.ingest, true),

  rule('svc-detector', ['Read', 'Describe'], 'topic', TOPIC.signins),
  rule('svc-detector', ['Read'], 'group', GROUP.detector),
  rule('svc-detector', ['Write', 'Describe'], 'topic', TOPIC.detections),
  rule('svc-detector', ['Write', 'Describe'], 'topic', TOPIC.quarantine),

  ...[TOPIC.signins, TOPIC.detections, TOPIC.erasures, TOPIC.audit, TOPIC.quarantine].map((t) =>
    rule('svc-console', ['Read', 'Describe'], 'topic', t),
  ),
  ...[TOPIC.erasures, TOPIC.audit, TOPIC.quarantine].map((t) => rule('svc-console', ['Write'], 'topic', t)),
  rule('svc-console', ['Read'], 'group', GROUP.console, true),
  // Lets the console show which detector instance owns which partition, and its lag.
  rule('svc-console', ['Describe'], 'group', GROUP.detector),
];
