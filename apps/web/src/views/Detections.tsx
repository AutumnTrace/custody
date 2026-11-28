import { useEffect, useState } from 'react';
import { api, type Detection } from '../api.ts';
import { ErrorLine, SeverityBadge } from '../components/ui.tsx';
import { clock, duration, RULE_LABEL, short } from '../format.ts';
import { useDebounced, useLive } from '../live.tsx';

export function Detections() {
  const [rows, setRows] = useState<Detection[]>([]);
  const [error, setError] = useState<unknown>(null);

  const load = () =>
    api.detections({ limit: 100 }).then(
      (r) => {
        setRows(r.items);
        setError(null);
      },
      setError,
    );
  useEffect(() => void load(), []);
  // Live items carry a summary only; refetch for evidence and windows.
  const refresh = useDebounced(() => void load(), 750);
  useLive(['detection'], refresh);

  return (
    <section aria-labelledby="detections-title">
      <h1 id="detections-title">Detections</h1>
      <p className="subtitle">Raised by the detector group from verified sign-ins, signed, and verified again here before they are stored.</p>
      <ErrorLine error={error} />
      <div className="card table-wrap">
        <table aria-label="Detections">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Rule</th>
              <th scope="col">Severity</th>
              <th scope="col">Summary</th>
              <th scope="col">Subject</th>
              <th scope="col">Window</th>
              <th scope="col">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={7} className="empty">
                  No detections yet.
                </td>
              </tr>
            ) : null}
            {rows.map((d) => (
              <tr key={d.detectionId} data-detection={d.detectionId} data-rule={d.rule} data-subject={d.subject}>
                <td className="num">{clock(d.appendedAt)}</td>
                <td>{RULE_LABEL[d.rule] ?? d.rule}</td>
                <td>
                  <SeverityBadge severity={d.severity} />
                </td>
                <td>{d.summary}</td>
                <td className="mono" title={d.subject}>
                  {short(d.subject)}
                </td>
                <td className="num">{duration(d.windowStart, d.windowEnd)}</td>
                <td className="num" title={d.evidence.join('\n')}>
                  {d.evidence.length} events
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
