import { useEffect, useState } from 'react';
import { api, type QuarantineItem } from '../api.ts';
import { ErrorLine } from '../components/ui.tsx';
import { compact, stamp } from '../format.ts';
import { useDebounced, useLive } from '../live.tsx';

// Same order as the verifier's checks.
const REASONS = [
  'malformed',
  'unknown-key',
  'bad-signature',
  'producer-mismatch',
  'key-not-yet-valid',
  'revoked-key',
  'type-not-allowed',
  'wrong-topic',
  'key-mismatch',
  'schema',
  'stale',
  'future',
  'replay',
];

/**
 * Records some consumer refused, with the reason. Everything in the
 * "claimed" columns came from the record itself and is unauthenticated.
 */
export function Quarantine() {
  const [reason, setReason] = useState<string | null>(null);
  const [rows, setRows] = useState<QuarantineItem[]>([]);
  const [error, setError] = useState<unknown>(null);

  const load = () =>
    api.quarantine({ limit: 200, reason }).then(
      (r) => {
        setRows(r.items);
        setError(null);
      },
      setError,
    );
  useEffect(() => void load(), [reason]);
  const refresh = useDebounced(() => void load(), 750);
  useLive(['quarantine'], refresh);

  const seen = new Map<string, number>();
  for (const r of rows) seen.set(r.reason, (seen.get(r.reason) ?? 0) + 1);

  return (
    <section aria-labelledby="quarantine-title">
      <h1 id="quarantine-title">Quarantine</h1>
      <p className="subtitle">
        Records that failed verification in the detector or the console. They were never acted on. Raw bytes stay in the quarantine topic; only their hash
        is shown.
      </p>
      <div className="toolbar" role="group" aria-label="Filter by reason">
        <button className="chip" type="button" aria-pressed={reason === null} onClick={() => setReason(null)}>
          all
        </button>
        {REASONS.map((r) => (
          <button key={r} className="chip" type="button" aria-pressed={reason === r} onClick={() => setReason(reason === r ? null : r)}>
            {r}
            {reason === null && seen.get(r) ? <span className="num"> {seen.get(r)}</span> : null}
          </button>
        ))}
      </div>
      <ErrorLine error={error} />
      <div className="card table-wrap">
        <table aria-label="Quarantined records">
          <thead>
            <tr>
              <th scope="col">First seen</th>
              <th scope="col">Reason</th>
              <th scope="col">Detail</th>
              <th scope="col">Record</th>
              <th scope="col">Claimed producer / kid</th>
              <th scope="col">Claimed type</th>
              <th scope="col">Seen by</th>
              <th scope="col">Size</th>
              <th scope="col">SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={9} className="empty">
                  Nothing quarantined{reason ? ` for ${reason}` : ''}. Try <span className="mono">pnpm attack</span>.
                </td>
              </tr>
            ) : null}
            {rows.map((q) => (
              <tr key={`${q.topic}/${q.partition}@${q.offset}`} data-quarantine={`${q.topic}/${q.partition}@${q.offset}`} data-reason={q.reason}>
                <td className="num">{stamp(q.firstSeen)}</td>
                <td>
                  <span className="reason">{q.reason}</span>
                </td>
                <td>{q.detail}</td>
                <td className="mono num">
                  {q.topic}/{q.partition}@{q.offset}
                </td>
                <td className="mono">
                  {q.claimed.producer ?? '–'} / {q.claimed.kid ?? '–'}
                </td>
                <td className="mono">{q.claimed.type ?? '–'}</td>
                <td>{q.seenBy.join(', ')}</td>
                <td className="num">{compact(q.size)} B</td>
                <td className="mono" title={q.sha256}>
                  {q.sha256.slice(0, 12)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
