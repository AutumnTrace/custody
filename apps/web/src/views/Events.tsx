import { useEffect, useId, useState, type FormEvent } from 'react';
import { api, ApiError, type EventItem, type Reveal } from '../api.ts';
import { Dialog, ErasedTag, ErrorLine, OutcomeBadge } from '../components/ui.tsx';
import { clock, short } from '../format.ts';
import { useLive } from '../live.tsx';

const CAP = 200;

interface Props {
  canReveal: boolean;
  canErase: boolean;
  subject: string | null;
  onSubject: (subject: string | null) => void;
}

/**
 * Sign-ins for this tenant, newest first, live. Personal fields are never
 * sent to the browser unless an investigator reveals one event, with a reason.
 */
export function Events({ canReveal, canErase, subject, onSubject }: Props) {
  const [rows, setRows] = useState<EventItem[]>([]);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const [error, setError] = useState<unknown>(null);
  const [revealing, setRevealing] = useState<EventItem | null>(null);
  const [erasing, setErasing] = useState<string | null>(null);

  useEffect(() => {
    let stale = false;
    api.events({ limit: 100, subject }).then(
      (r) => {
        if (!stale) {
          setRows(r.items);
          setError(null);
        }
      },
      (e) => !stale && setError(e),
    );
    return () => {
      stale = true;
    };
  }, [subject]);

  useLive(['event', 'erasure'], (items) => {
    const added: EventItem[] = [];
    const erased = new Set<string>();
    for (const i of items) {
      if (i.kind === 'erasure') erased.add(i.subject);
      else if (!subject || i.subject === subject) {
        added.push({
          id: i.id,
          subject: i.subject,
          type: 'signin.attempted',
          ts: i.ts,
          partition: i.partition,
          offset: i.offset,
          outcome: i.outcome,
          method: i.method,
          failure: i.failure,
          geo: { city: i.city, country: i.country },
          sealed: true,
          erased: false,
        });
      }
    }
    setRows((current) => {
      const known = new Set(current.map((r) => r.id));
      const next = [...added.filter((a) => !known.has(a.id)).reverse(), ...current].slice(0, CAP);
      return erased.size ? next.map((r) => (erased.has(r.subject) ? { ...r, erased: true } : r)) : next;
    });
    if (added.length) setFresh(new Set(added.map((a) => a.id)));
  });

  const markErased = (s: string) => setRows((rs) => rs.map((r) => (r.subject === s ? { ...r, erased: true } : r)));

  return (
    <section aria-labelledby="events-title">
      <h1 id="events-title">Events</h1>
      <p className="subtitle">
        Sign-in attempts as the console projected them from <span className="mono">signin.events</span>. Email, IP and user agent stay sealed under the
        person&apos;s own key.
      </p>
      {subject ? (
        <div className="toolbar">
          <span className="notice">
            Showing subject <span className="mono">{subject}</span>
          </span>
          {canErase ? (
            <button className="button danger small" type="button" onClick={() => setErasing(subject)}>
              Erase subject
            </button>
          ) : null}
          <button className="button small" type="button" onClick={() => onSubject(null)}>
            Show everyone
          </button>
        </div>
      ) : null}
      <ErrorLine error={error} />
      <div className="card table-wrap">
        <table aria-label="Sign-in events">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Subject</th>
              <th scope="col">Outcome</th>
              <th scope="col">Method</th>
              <th scope="col">Where</th>
              <th scope="col">Partition@offset</th>
              <th scope="col">Personal fields</th>
              {canReveal || canErase ? <th scope="col">Actions</th> : null}
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={8} className="empty">
                  No sign-ins yet. Send some with <span className="mono">pnpm load --events 500</span>.
                </td>
              </tr>
            ) : null}
            {rows.map((r) => (
              <tr key={r.id} className={fresh.has(r.id) ? 'fresh' : undefined} data-event={r.id} data-subject={r.subject}>
                <td className="num">{clock(r.ts)}</td>
                <td>
                  <button className="link mono" type="button" title={`Show only subject ${r.subject}`} onClick={() => onSubject(r.subject)}>
                    {short(r.subject)}
                  </button>
                </td>
                <td>
                  <OutcomeBadge outcome={r.outcome} />
                </td>
                <td>
                  {r.method}
                  {r.failure ? <span className="muted"> · {r.failure}</span> : null}
                </td>
                <td>
                  {r.geo.city}, {r.geo.country}
                </td>
                <td className="num mono">
                  {r.partition}@{r.offset}
                </td>
                <td>{r.erased ? <ErasedTag /> : <span className="sealed">sealed · email, IP, user agent</span>}</td>
                {canReveal || canErase ? (
                  <td>
                    {canReveal ? (
                      <button className="button small" type="button" disabled={r.erased} onClick={() => setRevealing(r)} aria-label={`Reveal event ${short(r.id)}`}>
                        Reveal
                      </button>
                    ) : null}
                    {canErase && !r.erased ? (
                      <button className="button small danger" type="button" onClick={() => setErasing(r.subject)} aria-label={`Erase subject ${short(r.subject)}`}>
                        Erase
                      </button>
                    ) : null}
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <RevealDialog
        event={revealing}
        onClose={() => setRevealing(null)}
        onErased={(s) => {
          markErased(s);
        }}
      />
      <EraseDialog
        subject={erasing}
        onClose={() => setErasing(null)}
        onErased={(s) => {
          markErased(s);
          setErasing(null);
        }}
      />
    </section>
  );
}

function RevealDialog({ event, onClose, onErased }: { event: EventItem | null; onClose: () => void; onErased: (subject: string) => void }) {
  const title = useId();
  const [reason, setReason] = useState('');
  const [result, setResult] = useState<Reveal | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setReason('');
    setResult(null);
    setError(null);
  }, [event?.id]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!event) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api.reveal(event.id, reason));
    } catch (err) {
      if (err instanceof ApiError && err.status === 410) {
        setError('This subject was erased. The sealed fields can no longer be opened by anyone.');
        onErased(event.subject);
      } else setError(err instanceof Error ? err.message : 'Reveal failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={event !== null} onClose={onClose} labelledBy={title}>
      <h2 id={title}>Reveal personal fields</h2>
      {event ? (
        <p className="subtitle">
          Event <span className="mono">{short(event.id)}</span>, subject <span className="mono">{short(event.subject)}</span>. The reveal is written to the
          audit log, with your reason, before the fields are shown.
        </p>
      ) : null}
      {result ? (
        <div className="grid" data-revealed={result.id}>
          <dl className="pii">
            <dt>Email</dt>
            <dd data-pii="email">{result.pii.email}</dd>
            <dt>IP</dt>
            <dd data-pii="ip">{result.pii.ip}</dd>
            <dt>User agent</dt>
            <dd>{result.pii.userAgent}</dd>
          </dl>
          <p className="notice">
            Audited as <span className="mono">{result.auditId}</span>.
          </p>
          <div className="dialog-actions">
            <button className="button primary" type="button" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      ) : (
        <form onSubmit={submit}>
          <label className="field">
            Reason (at least 8 characters, e.g. an incident number)
            <textarea required minLength={8} maxLength={200} rows={3} value={reason} onChange={(e) => setReason(e.target.value)} />
          </label>
          {error ? (
            <p className="error" role="alert">
              {error}
            </p>
          ) : null}
          <div className="dialog-actions">
            <button className="button" type="button" onClick={onClose}>
              Cancel
            </button>
            <button className="button primary" type="submit" disabled={busy || reason.trim().length < 8}>
              Reveal
            </button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

function EraseDialog({ subject, onClose, onErased }: { subject: string | null; onClose: () => void; onErased: (subject: string) => void }) {
  const title = useId();
  const [ticket, setTicket] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setTicket('');
    setError(null);
  }, [subject]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!subject) return;
    setBusy(true);
    setError(null);
    try {
      await api.erase(subject, ticket.trim() || null);
      onErased(subject);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Erasure failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={subject !== null} onClose={onClose} labelledBy={title}>
      <h2 id={title}>Erase subject</h2>
      <p className="subtitle">
        Deletes the data key and pseudonym of <span className="mono">{subject}</span>. Their events stay in Kafka and keep verifying, but nobody can open
        their sealed fields again. This can&apos;t be undone.
      </p>
      <form onSubmit={submit}>
        <label className="field">
          Request ticket (optional)
          <input value={ticket} maxLength={64} onChange={(e) => setTicket(e.target.value)} />
        </label>
        {error ? (
          <p className="error" role="alert">
            {error}
          </p>
        ) : null}
        <div className="dialog-actions">
          <button className="button" type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="button danger" type="submit" disabled={busy}>
            Erase for good
          </button>
        </div>
      </form>
    </Dialog>
  );
}
