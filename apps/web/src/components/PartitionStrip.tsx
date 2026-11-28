import { useState } from 'react';
import type { Pipeline } from '../api.ts';
import { count } from '../format.ts';
import { useWidth } from './ui.tsx';

const SLOTS = 8;

// Color follows the instance, not its rank: a slot, once given, is kept for
// the page's lifetime, so a detector leaving never repaints the survivors.
const assigned = new Map<string, number>();
function slotFor(clientId: string): number {
  const known = assigned.get(clientId);
  if (known !== undefined) return known;
  // Instances named "...-N" take slot N, which keeps colors stable across reloads too.
  const n = /-(\d+)$/.exec(clientId);
  const used = new Set(assigned.values());
  let slot = n ? (Number(n[1]) - 1) % SLOTS : 0;
  if (!n || used.has(slot)) {
    slot = 0;
    while (used.has(slot) && slot < SLOTS - 1) slot++;
  }
  assigned.set(clientId, slot);
  return slot;
}

export const ownerName = (clientId: string) => clientId.replace(/^detector-/, '');

/**
 * The sign-in topic's partitions, colored by the detector instance that owns
 * each one, with that partition's consumer lag underneath.
 */
export function PartitionStrip({ pipeline }: { pipeline: Pipeline }) {
  const [box, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const parts = pipeline.partitions;
  const owners = [...new Set(parts.map((p) => p.detector.owner).filter((o): o is string => o !== null))].sort();
  for (const o of owners) slotFor(o);
  const totalLag = parts.reduce((n, p) => n + (p.detector.lag ?? 0), 0);
  const projectorLag = parts.reduce((n, p) => n + (p.projector.lag ?? 0), 0);
  const active = hover !== null ? parts.find((p) => p.partition === hover) : undefined;
  const cellW = parts.length ? (width - 2 * (parts.length - 1)) / parts.length : 0;

  return (
    <div>
      <ul className="legend" aria-label="Detector instances">
        {owners.map((o) => (
          <li key={o}>
            <span className="key-rect" style={{ background: `var(--series-${slotFor(o) + 1})` }} aria-hidden="true" />
            {ownerName(o)}
            <span className="num">· {parts.filter((p) => p.detector.owner === o).length} partitions</span>
          </li>
        ))}
        {parts.some((p) => p.detector.owner === null) ? (
          <li>
            <span className="key-rect" style={{ background: 'var(--neutral-fill)' }} aria-hidden="true" />
            unassigned
          </li>
        ) : null}
      </ul>
      <div className="chart" ref={box}>
        <ul className="strip" aria-label={`Partitions of ${pipeline.topic ?? 'signin.events'}`} style={{ gridTemplateColumns: `repeat(${parts.length || 1}, minmax(0, 1fr))` }}>
          {parts.map((p) => {
            const owner = p.detector.owner;
            const slot = owner ? slotFor(owner) : null;
            const label = `Partition ${p.partition}: ${owner ? `owned by ${ownerName(owner)}` : 'unassigned'}, detector lag ${p.detector.lag ?? 'unknown'}, end offset ${p.end}`;
            return (
              <li
                key={p.partition}
                data-partition={p.partition}
                data-owner={owner ?? ''}
                tabIndex={0}
                aria-label={label}
                onPointerEnter={() => setHover(p.partition)}
                onPointerLeave={() => setHover(null)}
                onFocus={() => setHover(p.partition)}
                onBlur={() => setHover(null)}
              >
                <span
                  className="cell"
                  aria-hidden="true"
                  style={{
                    background: slot === null ? 'var(--neutral-fill)' : `var(--series-${slot + 1})`,
                    // Per slot and mode: white or near-black, whichever clears 4.5:1 on that fill.
                    color: slot === null ? 'var(--ink)' : `var(--series-${slot + 1}-ink)`,
                    filter: hover === p.partition ? 'brightness(1.08)' : undefined,
                  }}
                >
                  {p.partition}
                </span>
                <span className="lag" aria-hidden="true">
                  {p.detector.lag === null ? '–' : compactLag(p.detector.lag)}
                </span>
              </li>
            );
          })}
        </ul>
        {active ? (
          <div
            className="tooltip"
            aria-hidden="true"
            style={{ left: Math.max(0, Math.min(active.partition * (cellW + 2), width - 220)), top: 52 }}
          >
            <div className="t-head">partition {active.partition}</div>
            <div>
              <strong>{active.detector.owner ? ownerName(active.detector.owner) : 'unassigned'}</strong>
            </div>
            <div className="num">
              end offset <strong>{count(active.end)}</strong>
            </div>
            <div className="num">
              detector lag <strong>{active.detector.lag ?? '–'}</strong> · projector lag <strong>{active.projector.lag ?? '–'}</strong>
            </div>
          </div>
        ) : null}
      </div>
      <p className="subtitle" style={{ marginTop: 8 }}>
        Numbers under each partition are the detector group's lag in records. Total lag: detector <span className="num">{count(totalLag)}</span>, console
        projector <span className="num">{count(projectorLag)}</span>.
      </p>
      <details className="table-view">
        <summary>Show as table</summary>
        <div className="table-wrap">
          <table>
            <caption className="visually-hidden">Partition ownership and lag</caption>
            <thead>
              <tr>
                <th scope="col">Partition</th>
                <th scope="col">Owner</th>
                <th scope="col">End offset</th>
                <th scope="col">Detector lag</th>
                <th scope="col">Projector lag</th>
              </tr>
            </thead>
            <tbody>
              {parts.map((p) => (
                <tr key={p.partition}>
                  <td className="num">{p.partition}</td>
                  <td>{p.detector.owner ? ownerName(p.detector.owner) : 'unassigned'}</td>
                  <td className="num">{count(p.end)}</td>
                  <td className="num">{p.detector.lag ?? '–'}</td>
                  <td className="num">{p.projector.lag ?? '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}

const compactLag = (n: number) => (n >= 10_000 ? `${Math.round(n / 1000)}K` : count(n));
