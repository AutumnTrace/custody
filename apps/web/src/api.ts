// Typed client for the console API. Same origin, session cookie only.

export type Role = 'analyst' | 'investigator' | 'privacy-officer';
export type Permission = 'events:read' | 'detections:read' | 'quarantine:read' | 'pii:reveal' | 'audit:read' | 'subjects:erase';

export interface User {
  email: string;
  name: string;
  tenant: string;
  role: Role;
}

export interface Session {
  user: User;
  permissions: Permission[];
}

export interface Overview {
  windowMinutes: number;
  events: number;
  failures: number;
  detections: number;
  quarantined: number;
  subjects: number;
}

export interface PartitionView {
  partition: number;
  end: number;
  detector: { committed: number | null; lag: number | null; owner: string | null };
  projector: { committed: number | null; lag: number | null };
}

export interface Pipeline {
  at: string | null;
  topic?: string;
  partitions: PartitionView[];
  members: { id: string; clientId: string; host: string; partitions: number[] }[];
  rates: { at: string; appended: number; detected: number }[];
}

export interface EventItem {
  id: string;
  subject: string;
  type: string;
  producer?: string;
  kid?: string;
  ts: string;
  appendedAt?: string;
  partition: number;
  offset: string;
  outcome: 'success' | 'failure';
  method: string;
  failure: string | null;
  ipToken?: string;
  geo: { country: string; city: string; lat?: number; lon?: number };
  sealed: boolean;
  erased: boolean;
}

export interface Reveal {
  id: string;
  auditId: string;
  pii: { email: string; ip: string; userAgent: string };
}

export interface Detection {
  detectionId: string;
  eventId: string;
  subject: string;
  rule: 'brute-force' | 'impossible-travel';
  severity: 'medium' | 'high';
  summary: string;
  evidence: string[];
  metrics: Record<string, number>;
  windowStart: string;
  windowEnd: string;
  appendedAt: string;
}

export interface QuarantineItem {
  topic: string;
  partition: number;
  offset: string;
  reason: string;
  detail: string;
  claimed: { id?: string; type?: string; tenant?: string; producer?: string; kid?: string };
  sha256: string;
  size: number;
  seenBy: string[];
  appendedAt: string;
  firstSeen: string;
}

export interface Audit {
  reveals: { auditId: string; subject: string; eventId: string; actor: string; role: string; reason: string; at: string }[];
  erasures: { subject: string; requestedBy: string; ticket: string | null; at: string }[];
}

export type LiveItem =
  | { kind: 'event'; tenant: string; id: string; subject: string; outcome: 'success' | 'failure'; method: string; failure: string | null; city: string; country: string; ts: string; partition: number; offset: string }
  | { kind: 'detection'; tenant: string; detectionId: string; subject: string; rule: Detection['rule']; severity: Detection['severity']; summary: string; at: string }
  | { kind: 'erasure'; tenant: string; subject: string; at: string }
  | { kind: 'audit'; tenant: string; actor: string; revealed: string; at: string }
  | { kind: 'quarantine'; tenant: string | null; reason: string; by: string; topic: string; partition: number; offset: string; at: string };

export class ApiError extends Error {
  readonly status: number;
  readonly body: Record<string, unknown>;
  readonly retryAfter: number | null;

  constructor(status: number, body: Record<string, unknown>, retryAfter: number | null) {
    super(typeof body.message === 'string' ? body.message : `request failed (${status})`);
    this.status = status;
    this.body = body;
    this.retryAfter = retryAfter;
  }
}

async function request<T>(method: 'GET' | 'POST' | 'DELETE', path: string, body?: unknown): Promise<T> {
  // The console refuses state-changing requests without a JSON body type.
  const init: RequestInit = { method, credentials: 'same-origin', headers: { accept: 'application/json' } };
  if (method !== 'GET') {
    init.headers = { ...init.headers, 'content-type': 'application/json' };
    init.body = JSON.stringify(body ?? {});
  }
  const res = await fetch(path, init);
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  const json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    const retry = res.headers.get('retry-after');
    throw new ApiError(res.status, json, retry ? Number(retry) : null);
  }
  return json as T;
}

const qs = (params: Record<string, string | number | undefined | null>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : '';
};

export const api = {
  session: () => request<Session>('GET', '/api/session'),
  login: (email: string, password: string) => request<Session>('POST', '/api/session', { email, password }),
  logout: () => request<void>('DELETE', '/api/session'),
  overview: () => request<Overview>('GET', '/api/overview'),
  pipeline: () => request<Pipeline>('GET', '/api/pipeline'),
  events: (p: { limit?: number; subject?: string | null } = {}) => request<{ items: EventItem[] }>('GET', `/api/events${qs(p)}`),
  reveal: (id: string, reason: string) => request<Reveal>('POST', `/api/events/${encodeURIComponent(id)}/reveal`, { reason }),
  erase: (subject: string, ticket: string | null) =>
    request<{ subject: string; erased: true }>('POST', `/api/subjects/${encodeURIComponent(subject)}/erase`, { ticket }),
  detections: (p: { limit?: number } = {}) => request<{ items: Detection[] }>('GET', `/api/detections${qs(p)}`),
  quarantine: (p: { limit?: number; reason?: string | null } = {}) => request<{ items: QuarantineItem[] }>('GET', `/api/quarantine${qs(p)}`),
  audit: () => request<Audit>('GET', '/api/audit'),
};
