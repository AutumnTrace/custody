import { useState, type KeyboardEvent, type PointerEvent } from 'react';
import type { Pipeline } from '../api.ts';
import { clock, count } from '../format.ts';
import { useWidth } from './ui.tsx';

const HEIGHT = 190;
const PAD = { top: 10, right: 12, bottom: 24, left: 44 };

const SERIES = [
  { key: 'appended', label: 'Appended to signin.events', color: 'var(--series-1)' },
  { key: 'detected', label: 'Processed by the detector group', color: 'var(--series-2)' },
] as const;

/** Clean tick step for a max value: 1, 2 or 5 times a power of ten. */
function ticks(max: number): number[] {
  const raw = Math.max(10, max) / 4;
  const pow = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw) ?? raw;
  const top = Math.ceil(Math.max(10, max) / step) * step;
  return Array.from({ length: Math.round(top / step) + 1 }, (_, i) => i * step);
}

const tickLabel = (v: number) => (v >= 10_000 ? `${Math.round(v / 1000)}K` : count(v));

/**
 * Records per second on the sign-in topic against what the detector group
 * committed, sampled every two seconds. One y-axis, two lines, a crosshair
 * that snaps to the nearest sample.
 */
export function ThroughputChart({ rates }: { rates: Pipeline['rates'] }) {
  const [box, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const data = rates;
  const innerW = Math.max(0, width - PAD.left - PAD.right);
  const innerH = HEIGHT - PAD.top - PAD.bottom;
  const max = Math.max(0, ...data.flatMap((d) => [d.appended, d.detected]));
  const yTicks = ticks(max);
  const yMax = yTicks[yTicks.length - 1] ?? 10;
  const x = (i: number) => PAD.left + (data.length <= 1 ? innerW : (i / (data.length - 1)) * innerW);
  const y = (v: number) => PAD.top + innerH - (v / yMax) * innerH;
  const path = (k: 'appended' | 'detected') => data.map((d, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(d[k]).toFixed(1)}`).join('');
  const last = data[data.length - 1];
  const active = hover !== null ? data[hover] : undefined;

  const onPointer = (e: PointerEvent<SVGSVGElement>) => {
    if (data.length === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - rect.left - PAD.left;
    const i = Math.round((px / Math.max(1, innerW)) * (data.length - 1));
    setHover(Math.min(data.length - 1, Math.max(0, i)));
  };
  const onKey = (e: KeyboardEvent<SVGSVGElement>) => {
    if (data.length === 0) return;
    if (e.key === 'ArrowLeft') setHover((h) => Math.max(0, (h ?? data.length) - 1));
    else if (e.key === 'ArrowRight') setHover((h) => Math.min(data.length - 1, (h ?? -1) + 1));
    else if (e.key === 'Escape') setHover(null);
    else return;
    e.preventDefault();
  };

  const summary = last
    ? `Records per second, last ${data.length * 2} seconds. Latest: ${count(last.appended)} appended, ${count(last.detected)} processed.`
    : 'No samples yet.';

  return (
    <div>
      <ul className="legend" aria-label="Series">
        {SERIES.map((s) => (
          <li key={s.key}>
            <span className="key-line" style={{ background: s.color }} aria-hidden="true" />
            {s.label}
            {last ? <strong className="num">{count(last[s.key])}/s</strong> : null}
          </li>
        ))}
      </ul>
      <div className="chart" ref={box}>
        {width > 0 ? (
          <svg
            width={width}
            height={HEIGHT}
            role="img"
            aria-label={summary}
            tabIndex={0}
            onPointerMove={onPointer}
            onPointerLeave={() => setHover(null)}
            onKeyDown={onKey}
            onBlur={() => setHover(null)}
          >
            {yTicks.map((t) => (
              <g key={t}>
                <line x1={PAD.left} x2={width - PAD.right} y1={y(t)} y2={y(t)} stroke={t === 0 ? 'var(--baseline)' : 'var(--hairline)'} strokeWidth="1" />
                <text x={PAD.left - 8} y={y(t)} dy="0.32em" textAnchor="end" fontSize="11" fill="var(--ink-2)" className="num">
                  {tickLabel(t)}
                </text>
              </g>
            ))}
            {data.length > 1 ? (
              <>
                <text x={PAD.left} y={HEIGHT - 6} fontSize="11" fill="var(--ink-2)">
                  {clock(data[0]!.at)}
                </text>
                <text x={width - PAD.right} y={HEIGHT - 6} fontSize="11" fill="var(--ink-2)" textAnchor="end">
                  {clock(last!.at)}
                </text>
              </>
            ) : null}
            {data.length > 0
              ? SERIES.map((s) => (
                  <path key={s.key} d={path(s.key)} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
                ))
              : null}
            {last && hover === null
              ? SERIES.map((s) => (
                  <circle key={s.key} cx={x(data.length - 1)} cy={y(last[s.key])} r="4" fill={s.color} stroke="var(--surface)" strokeWidth="2" />
                ))
              : null}
            {active ? (
              <g>
                <line x1={x(hover!)} x2={x(hover!)} y1={PAD.top} y2={PAD.top + innerH} stroke="var(--baseline)" strokeWidth="1" />
                {SERIES.map((s) => (
                  <circle key={s.key} cx={x(hover!)} cy={y(active[s.key])} r="4" fill={s.color} stroke="var(--surface)" strokeWidth="2" />
                ))}
              </g>
            ) : null}
          </svg>
        ) : null}
        {active ? (
          <div className="tooltip" style={{ left: Math.min(x(hover!) + 10, width - 190), top: 8 }} aria-hidden="true">
            <div className="t-head">{clock(active.at)}</div>
            {SERIES.map((s) => (
              <div className="t-row" key={s.key}>
                <span className="key-line" style={{ background: s.color }} />
                <strong>{count(active[s.key])}/s</strong>
                <span className="muted">{s.key}</span>
              </div>
            ))}
          </div>
        ) : null}
      </div>
      <details className="table-view">
        <summary>Show as table</summary>
        <div className="table-wrap">
          <table>
            <caption className="visually-hidden">Records per second by sample</caption>
            <thead>
              <tr>
                <th scope="col">Sample</th>
                <th scope="col">Appended/s</th>
                <th scope="col">Processed/s</th>
              </tr>
            </thead>
            <tbody>
              {data
                .slice(-15)
                .reverse()
                .map((d) => (
                  <tr key={d.at}>
                    <td className="num">{clock(d.at)}</td>
                    <td className="num">{count(d.appended)}</td>
                    <td className="num">{count(d.detected)}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
