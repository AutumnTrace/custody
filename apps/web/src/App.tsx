import { useEffect, useState, type FormEvent, type MouseEvent } from 'react';
import { api, ApiError, type Permission, type Session } from './api.ts';
import { ErrorLine } from './components/ui.tsx';
import { ROLE_LABEL } from './format.ts';
import { LiveProvider, useLiveState } from './live.tsx';
import { Audit } from './views/Audit.tsx';
import { Detections } from './views/Detections.tsx';
import { Events } from './views/Events.tsx';
import { Overview } from './views/Overview.tsx';
import { Quarantine } from './views/Quarantine.tsx';

const TABS: { id: string; label: string; needs: Permission }[] = [
  { id: 'overview', label: 'Overview', needs: 'events:read' },
  { id: 'events', label: 'Events', needs: 'events:read' },
  { id: 'detections', label: 'Detections', needs: 'detections:read' },
  { id: 'quarantine', label: 'Quarantine', needs: 'quarantine:read' },
  { id: 'audit', label: 'Audit', needs: 'audit:read' },
];

export function App() {
  const [session, setSession] = useState<Session | null | undefined>(undefined);

  useEffect(() => {
    api.session().then(setSession, () => setSession(null));
  }, []);

  if (session === undefined) return <p className="empty">Loading…</p>;
  if (session === null) return <SignIn onSignedIn={setSession} />;
  return (
    <LiveProvider>
      <Shell
        session={session}
        onSignOut={() => {
          void api.logout().finally(() => setSession(null));
        }}
      />
    </LiveProvider>
  );
}

function SignIn({ onSignedIn }: { onSignedIn: (s: Session) => void }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await api.login(email, password));
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) setError(`Too many failed attempts. Try again in ${err.retryAfter ?? 60} s.`);
      else if (err instanceof ApiError && err.status === 401) setError('Wrong email or password.');
      else setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="signin">
      <div className="card">
        <div className="wordmark">custody console</div>
        <p className="subtitle">Sign in with a demo login from <span className="mono">.secrets/demo/logins.json</span>.</p>
        <form onSubmit={submit}>
          <label className="field">
            Email
            <input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
          <label className="field">
            Password
            <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
          </label>
          {error ? (
            <p className="error" role="alert">
              {error}
            </p>
          ) : null}
          <button className="button primary" type="submit" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </div>
    </main>
  );
}

function currentTab(allowed: string[]): string {
  const t = new URLSearchParams(window.location.search).get('tab');
  return t && allowed.includes(t) ? t : allowed[0]!;
}

function Shell({ session, onSignOut }: { session: Session; onSignOut: () => void }) {
  const tabs = TABS.filter((t) => session.permissions.includes(t.needs));
  const [tab, setTab] = useState(() => currentTab(tabs.map((t) => t.id)));
  const [subject, setSubject] = useState<string | null>(null);
  const live = useLiveState();

  useEffect(() => {
    const onPop = () => setTab(currentTab(tabs.map((t) => t.id)));
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  });

  const go = (id: string) => (e: MouseEvent) => {
    e.preventDefault();
    window.history.pushState(null, '', `?tab=${id}`);
    setTab(id);
  };
  const can = (p: Permission) => session.permissions.includes(p);

  return (
    <div className="shell">
      <header className="topbar">
        <div className="wordmark">custody</div>
        <span className="tenant" title="Everything below is scoped to this tenant">
          tenant <strong>{session.user.tenant}</strong>
        </span>
        <span className="live-state" data-state={live} role="status">
          {live === 'live' ? 'live' : live}
        </span>
        <span className="spacer" />
        <div className="who">
          <div>{session.user.name}</div>
          <div className="muted" data-role={session.user.role}>
            {ROLE_LABEL[session.user.role] ?? session.user.role}
          </div>
        </div>
        <button className="button small" type="button" onClick={onSignOut}>
          Sign out
        </button>
      </header>
      <nav className="tabs" aria-label="Sections">
        {tabs.map((t) => (
          <a key={t.id} href={`?tab=${t.id}`} aria-current={t.id === tab ? 'page' : undefined} onClick={go(t.id)}>
            {t.label}
          </a>
        ))}
      </nav>
      <main>
        {tab === 'overview' ? <Overview /> : null}
        {tab === 'events' ? (
          <Events canReveal={can('pii:reveal')} canErase={can('subjects:erase')} subject={subject} onSubject={setSubject} />
        ) : null}
        {tab === 'detections' ? <Detections /> : null}
        {tab === 'quarantine' ? <Quarantine /> : null}
        {tab === 'audit' ? <Audit /> : null}
        {tabs.length === 0 ? <ErrorLine error="This role has no sections." /> : null}
      </main>
    </div>
  );
}
