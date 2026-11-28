import { useState } from 'react';
import { api, type Detection, type Overview as OverviewData, type Pipeline } from '../api.ts';
import { PartitionStrip } from '../components/PartitionStrip.tsx';
import { ThroughputChart } from '../components/ThroughputChart.tsx';
import { ErrorLine, SeverityBadge } from '../components/ui.tsx';
import { clock, compact, RULE_LABEL, short } from '../format.ts';
import { useDebounced, useInterval, useLive } from '../live.tsx';

type FeedItem = Pick<Detection, 'detectionId' | 'subject' | 'rule' | 'severity' | 'summary'> & { at: string };

export function Overview() {
  const [stats, setStats] = useState<OverviewData | null>(null);
  const [pipeline, setPipeline] = useState<Pipeline | null>(null);
  const [feed, setFeed] = useState<FeedItem[]>([]);
  const [error, setError] = useState<unknown>(null);

  useInterval(() => {
    api.overview().then(setStats, setError);
  }, 5000);
  useInterval(() => {
    api.pipeline().then((p) => {
      setPipeline(p);
      setError(null);
    }, setError);
  }, 2000);
  useInterval(() => {
    api.detections({ limit: 8 }).then((r) => setFeed(r.items.map((d) => ({ ...d, at: d.appendedAt }))), setError);
  }, 30_000);

  const refreshStats = useDebounced(() => void api.overview().then(setStats, setError), 1000);
  useLive(['detection', 'quarantine'], (items) => {
    const detections = items.filter((i) => i.kind === 'detection');
    if (detections.length) setFeed((f) => [...detections.reverse(), ...f].slice(0, 8));
    refreshStats();
  });

  const tiles: [string, number | undefined][] = [
    ['Sign-ins', stats?.events],
    ['Failed sign-ins', stats?.failures],
    ['People signing in', stats?.subjects],
    ['Detections', stats?.detections],
    ['Quarantined records', stats?.quarantined],
  ];

  return (
    <section aria-labelledby="overview-title">
      <h1 id="overview-title">Overview</h1>
      <p className="subtitle">Counts for the last {stats?.windowMinutes ?? 15} minutes, this tenant only. The pipeline panels are cluster-wide.</p>
      <ErrorLine error={error} />
      <div className="tiles">
        {tiles.map(([label, value]) => (
          <div className="card tile" key={label}>
            <div className="label">{label}</div>
            <div className="value" data-tile={label}>
              {value === undefined ? '–' : compact(value)}
            </div>
          </div>
        ))}
      </div>
      <div className="grid two">
        <div className="grid">
          <div className="card">
            <h2>Throughput</h2>
            <p className="subtitle">Records per second, sampled every 2 s from end offsets and committed offsets.</p>
            <ThroughputChart rates={pipeline?.rates ?? []} />
          </div>
          <div className="card">
            <h2>Partition ownership</h2>
            <p className="subtitle">
              Which detector instance owns each partition of <span className="mono">{pipeline?.topic ?? 'signin.events'}</span>. Start more detectors and the
              group rebalances.
            </p>
            {pipeline ? <PartitionStrip pipeline={pipeline} /> : <p className="empty">Waiting for the first sample…</p>}
          </div>
        </div>
        <div className="card">
          <h2>Latest detections</h2>
          <p className="subtitle">Signed by the detector, verified by the console before they are shown.</p>
          {feed.length === 0 ? (
            <p className="empty">No detections yet.</p>
          ) : (
            <ul className="feed" aria-label="Latest detections">
              {feed.map((d) => (
                <li key={d.detectionId} data-detection={d.detectionId}>
                  <div style={{ display: 'flex', gap: 8, justifyContent: 'space-between' }}>
                    <strong>{RULE_LABEL[d.rule] ?? d.rule}</strong>
                    <SeverityBadge severity={d.severity} />
                  </div>
                  <div>{d.summary}</div>
                  <div className="muted num">
                    {clock(d.at)} · subject <span className="mono" title={d.subject}>{short(d.subject)}</span>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </section>
  );
}
