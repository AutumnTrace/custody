import { describe, expect, it } from 'vitest';
import { signInEnvelope, testKey, T0 } from '@custody/envelope/testkit';
import { DEFAULT_RULES, detectionId, DetectionState, haversineKm } from './rules.ts';

const key = testKey('ingest');
const subject = '0190c3f0-0000-7000-8000-00000000aaaa';
const CHISINAU = { country: 'MD', city: 'Chisinau', lat: 47.01, lon: 28.86 };
const BUCHAREST = { country: 'RO', city: 'Bucharest', lat: 44.43, lon: 26.1 };
const SINGAPORE = { country: 'SG', city: 'Singapore', lat: 1.35, lon: 103.82 };

const failure = (at: number, s = subject) => signInEnvelope(key, { at, subject: s });
const success = (at: number, geo = CHISINAU, s = subject) =>
  signInEnvelope(key, { at, subject: s, data: { outcome: 'success', failure: null, geo } });

describe('brute force', () => {
  it('raises once the fifth failure lands inside the window', () => {
    const state = new DetectionState();
    const out = [0, 1, 2, 3].flatMap((i) => state.apply(failure(T0 + i * 10_000)));
    expect(out).toEqual([]);
    const [d] = state.apply(failure(T0 + 40_000));
    expect(d?.data).toMatchObject({ rule: 'brute-force', severity: 'medium', metrics: { failures: 5, seconds: 40 } });
    expect(d?.data.evidence).toHaveLength(5);
  });

  it('forgets failures older than the window', () => {
    const state = new DetectionState();
    const window = DEFAULT_RULES.bruteForce.windowMs;
    for (let i = 0; i < 4; i++) state.apply(failure(T0 + i));
    expect(state.apply(failure(T0 + window + 10))).toEqual([]);
  });

  it('needs a fresh set of failures before raising again', () => {
    const state = new DetectionState();
    const raised = Array.from({ length: 9 }, (_, i) => state.apply(failure(T0 + i * 1000))).flat();
    expect(raised).toHaveLength(1);
    expect(state.apply(failure(T0 + 9_000))).toHaveLength(1);
  });

  it('counts per subject', () => {
    const state = new DetectionState();
    const a = '0190c3f0-0000-7000-8000-00000000000a';
    const b = '0190c3f0-0000-7000-8000-00000000000b';
    const out = [
      ...[0, 1, 2, 3, 4].flatMap((i) => state.apply(failure(T0 + i, a))),
      ...[0, 1, 2, 3].flatMap((i) => state.apply(failure(T0 + i, b))),
    ];
    expect(out.map((d) => d.subject)).toEqual([a]);
    expect(state.size).toBe(2);
  });

  it('ignores successes in the count', () => {
    const state = new DetectionState();
    for (let i = 0; i < 4; i++) state.apply(failure(T0 + i * 1000));
    state.apply(success(T0 + 4_500));
    expect(state.apply(failure(T0 + 5_000))).toHaveLength(1);
  });
});

describe('impossible travel', () => {
  it('raises on a success too far away, too soon', () => {
    const state = new DetectionState();
    state.apply(success(T0));
    const [d] = state.apply(success(T0 + 2 * 3_600_000, SINGAPORE));
    expect(d?.data).toMatchObject({ rule: 'impossible-travel', severity: 'high' });
    expect(d?.data.metrics.km).toBeGreaterThan(8_000);
    expect(d?.data.summary).toMatch(/^Chisinau → Singapore: \d+ km in 120 min$/);
  });

  it('allows a short trip, even a fast one', () => {
    // Chisinau to Bucharest is ~360 km: under the 500 km floor.
    const state = new DetectionState();
    state.apply(success(T0));
    expect(state.apply(success(T0 + 10 * 60_000, BUCHAREST))).toEqual([]);
  });

  it('allows a long trip at airliner speed', () => {
    const state = new DetectionState();
    state.apply(success(T0));
    expect(state.apply(success(T0 + 14 * 3_600_000, SINGAPORE))).toEqual([]);
  });

  it('only compares successes, and only within the lookback', () => {
    const state = new DetectionState();
    state.apply(success(T0));
    state.apply(signInEnvelope(key, { at: T0 + 60_000, subject, data: { geo: SINGAPORE } })); // a failure from far away
    expect(state.apply(success(T0 + DEFAULT_RULES.travel.lookbackMs + 1, SINGAPORE))).toEqual([]);
  });
});

describe('detection ids', () => {
  it('derive from rule, tenant, subject and first evidence, so reprocessing yields the same id', () => {
    const events = [0, 1, 2, 3, 4].map((i) => failure(T0 + i));
    const first = new DetectionState();
    const second = new DetectionState();
    const a = events.flatMap((e) => first.apply(e));
    const b = events.flatMap((e) => second.apply(e));
    expect(a[0]!.data.detectionId).toBe(b[0]!.data.detectionId);
    expect(a[0]!.data.detectionId).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(detectionId('brute-force', 't', 's', 'e')).not.toBe(detectionId('impossible-travel', 't', 's', 'e'));
    expect(detectionId('brute-force', 't', 's', 'e')).not.toBe(detectionId('brute-force', 'u', 's', 'e'));
  });
});

describe('memory', () => {
  it('drops idle subjects on sweep', () => {
    const state = new DetectionState();
    state.apply(failure(T0));
    state.apply(failure(T0, '0190c3f0-0000-7000-8000-00000000000c'));
    expect(state.sweep(T0 + DEFAULT_RULES.idleMs + 1)).toBe(2);
    expect(state.size).toBe(0);
  });
});

it('haversine distance is about right', () => {
  expect(Math.round(haversineKm(CHISINAU.lat, CHISINAU.lon, BUCHAREST.lat, BUCHAREST.lon))).toBeGreaterThan(340);
  expect(Math.round(haversineKm(CHISINAU.lat, CHISINAU.lon, BUCHAREST.lat, BUCHAREST.lon))).toBeLessThan(380);
});
