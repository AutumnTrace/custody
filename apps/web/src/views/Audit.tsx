import { useEffect, useState } from 'react';
import { api, type Audit as AuditData } from '../api.ts';
import { ErrorLine } from '../components/ui.tsx';
import { ROLE_LABEL, short, stamp } from '../format.ts';
import { useDebounced, useLive } from '../live.tsx';

/** Who opened whose sealed fields and why, and which subjects were erased. */
export function Audit() {
  const [data, setData] = useState<AuditData | null>(null);
  const [error, setError] = useState<unknown>(null);

  const load = () =>
    api.audit().then(
      (r) => {
        setData(r);
        setError(null);
      },
      setError,
    );
  useEffect(() => void load(), []);
  const refresh = useDebounced(() => void load(), 500);
  useLive(['audit', 'erasure'], refresh);

  return (
    <section aria-labelledby="audit-title">
      <h1 id="audit-title">Audit</h1>
      <p className="subtitle">
        Every reveal is a signed <span className="mono">pii.revealed</span> event on <span className="mono">audit.access</span>, committed before the
        plaintext was returned.
      </p>
      <ErrorLine error={error} />
      <div className="grid">
        <div className="card table-wrap">
          <h2>Reveals</h2>
          <table aria-label="Reveals">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Who</th>
                <th scope="col">Role</th>
                <th scope="col">Reason</th>
                <th scope="col">Event</th>
                <th scope="col">Subject</th>
              </tr>
            </thead>
            <tbody>
              {data && data.reveals.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty">
                    No reveals yet.
                  </td>
                </tr>
              ) : null}
              {data?.reveals.map((r) => (
                <tr key={r.auditId} data-audit={r.auditId}>
                  <td className="num">{stamp(r.at)}</td>
                  <td>{r.actor}</td>
                  <td>{ROLE_LABEL[r.role] ?? r.role}</td>
                  <td>{r.reason}</td>
                  <td className="mono" title={r.eventId}>
                    {short(r.eventId)}
                  </td>
                  <td className="mono" title={r.subject}>
                    {short(r.subject)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div className="card table-wrap">
          <h2>Erasures</h2>
          <table aria-label="Erasures">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Subject</th>
                <th scope="col">Requested by</th>
                <th scope="col">Ticket</th>
              </tr>
            </thead>
            <tbody>
              {data && data.erasures.length === 0 ? (
                <tr>
                  <td colSpan={4} className="empty">
                    No erasures yet.
                  </td>
                </tr>
              ) : null}
              {data?.erasures.map((e) => (
                <tr key={e.subject} data-erased={e.subject}>
                  <td className="num">{stamp(e.at)}</td>
                  <td className="mono" title={e.subject}>
                    {short(e.subject)}
                  </td>
                  <td>{e.requestedBy}</td>
                  <td>{e.ticket ?? '–'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
