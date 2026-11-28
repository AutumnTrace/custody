import { createHash } from 'node:crypto';
import type { DetectionData, Envelope } from '@custody/envelope';

export interface RuleConfig {
  bruteForce: { failures: number; windowMs: number };
  travel: { minKm: number; maxKmh: number; lookbackMs: number };
  /** Subjects with no activity for this long are dropped from memory. */
  idleMs: number;
}

export const DEFAULT_RULES: RuleConfig = {
  bruteForce: { failures: 5, windowMs: 5 * 60_000 },
  travel: { minKm: 500, maxKmh: 900, lookbackMs: 12 * 3_600_000 },
  idleMs: 12 * 3_600_000,
};

export interface DetectionDraft {
  tenant: string;
  subject: string;
  data: DetectionData;
}

interface Attempt {
  id: string;
  at: number;
}

interface SubjectState {
  failures: Attempt[];
  lastSuccess: (Attempt & { lat: number; lon: number; city: string; country: string }) | null;
  lastSeen: number;
}

/**
 * Per-subject detection state for the partitions one detector instance owns.
 * Every sign-in for a subject is on one partition (the record key is
 * tenant:subject), in order, so a single owner sees a subject's whole
 * history and no coordination between instances is needed.
 *
 * Time is the envelope's producer time, which verification has already held
 * to within a few seconds of the broker's append time.
 */
export class DetectionState {
  private readonly subjects = new Map<string, SubjectState>();
  private readonly config: RuleConfig;

  constructor(config: RuleConfig = DEFAULT_RULES) {
    this.config = config;
  }

  get size(): number {
    return this.subjects.size;
  }

  apply(e: Envelope<'signin.attempted'>): DetectionDraft[] {
    const at = Date.parse(e.ts);
    const key = `${e.tenant}:${e.subject}`;
    const s = this.subjects.get(key) ?? { failures: [], lastSuccess: null, lastSeen: at };
    s.lastSeen = Math.max(s.lastSeen, at);
    this.subjects.set(key, s);
    const out: DetectionDraft[] = [];

    if (e.data.outcome === 'failure') {
      const { failures, windowMs } = this.config.bruteForce;
      s.failures = s.failures.filter((f) => at - f.at < windowMs);
      s.failures.push({ id: e.id, at });
      if (s.failures.length >= failures) {
        const first = s.failures[0]!;
        const seconds = Math.round((at - first.at) / 1000);
        out.push(
          draft(e, {
            rule: 'brute-force',
            severity: 'medium',
            windowStart: iso(first.at),
            windowEnd: iso(at),
            evidence: s.failures.map((f) => f.id),
            summary: `${s.failures.length} failed sign-ins in ${seconds} s`,
            metrics: { failures: s.failures.length, seconds },
          }),
        );
        // Start counting again: the next alert needs another full set of failures.
        s.failures = [];
      }
      return out;
    }

    const { minKm, maxKmh, lookbackMs } = this.config.travel;
    const prev = s.lastSuccess;
    if (prev && at > prev.at && at - prev.at <= lookbackMs) {
      const km = haversineKm(prev.lat, prev.lon, e.data.geo.lat, e.data.geo.lon);
      const hours = (at - prev.at) / 3_600_000;
      const kmh = km / hours;
      if (km >= minKm && kmh > maxKmh) {
        const minutes = Math.round((at - prev.at) / 60_000);
        const seconds = Math.round((at - prev.at) / 1000);
        const elapsed = seconds < 120 ? `${seconds} s` : `${minutes} min`;
        out.push(
          draft(e, {
            rule: 'impossible-travel',
            severity: 'high',
            windowStart: iso(prev.at),
            windowEnd: iso(at),
            evidence: [prev.id, e.id],
            summary: `${prev.city} → ${e.data.geo.city}: ${Math.round(km)} km in ${elapsed}`,
            metrics: { km: Math.round(km), minutes, kmh: Math.round(kmh) },
          }),
        );
      }
    }
    s.lastSuccess = { id: e.id, at, ...e.data.geo };
    return out;
  }

  /** Drops subjects idle for longer than `idleMs` before `now`. Returns how many. */
  sweep(now: number): number {
    let dropped = 0;
    for (const [key, s] of this.subjects) {
      if (now - s.lastSeen > this.config.idleMs) {
        this.subjects.delete(key);
        dropped++;
      }
    }
    return dropped;
  }
}

function draft(e: Envelope<'signin.attempted'>, d: Omit<DetectionData, 'detectionId'>): DetectionDraft {
  return { tenant: e.tenant, subject: e.subject, data: { detectionId: detectionId(d.rule, e.tenant, e.subject, d.evidence[0]!), ...d } };
}

/**
 * UUIDv8 (RFC 9562, custom) from a SHA-256 of what identifies the detection.
 * Reprocessing the same records yields the same id.
 */
export function detectionId(rule: string, tenant: string, subject: string, firstEvidence: string): string {
  const h = createHash('sha256').update(`${rule}\n${tenant}\n${subject}\n${firstEvidence}`).digest();
  h[6] = 0x80 | (h[6]! & 0x0f);
  h[8] = 0x80 | (h[8]! & 0x3f);
  const x = h.subarray(0, 16).toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20)}`;
}

export function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const r = (d: number) => (d * Math.PI) / 180;
  const a = Math.sin(r(lat2 - lat1) / 2) ** 2 + Math.cos(r(lat1)) * Math.cos(r(lat2)) * Math.sin(r(lon2 - lon1) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(a)));
}

const iso = (ms: number) => new Date(ms).toISOString();
