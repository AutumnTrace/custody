import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import type { LiveItem } from './api.ts';

type Listener = (items: LiveItem[]) => void;
export type LiveState = 'connecting' | 'live' | 'reconnecting';

interface Live {
  subscribe(listener: Listener): () => void;
  state: LiveState;
}

const LiveContext = createContext<Live | null>(null);

/**
 * One EventSource for the whole app. The console batches changes every
 * 250 ms and only sends what this session's tenant and role may see.
 */
export function LiveProvider({ children }: { children: ReactNode }) {
  const listeners = useRef(new Set<Listener>());
  const [state, setState] = useState<LiveState>('connecting');

  useEffect(() => {
    const source = new EventSource('/api/stream');
    source.onopen = () => setState('live');
    source.onerror = () => setState('reconnecting');
    source.addEventListener('changes', (e) => {
      let items: LiveItem[];
      try {
        items = JSON.parse((e as MessageEvent<string>).data) as LiveItem[];
      } catch {
        return;
      }
      for (const l of listeners.current) l(items);
    });
    return () => source.close();
  }, []);

  const value: Live = {
    state,
    subscribe(listener) {
      listeners.current.add(listener);
      return () => listeners.current.delete(listener);
    },
  };
  return <LiveContext.Provider value={value}>{children}</LiveContext.Provider>;
}

export function useLiveState(): LiveState {
  return useContext(LiveContext)?.state ?? 'connecting';
}

/** Calls `onItems` with every live batch, filtered to the given kinds. */
export function useLive<K extends LiveItem['kind']>(kinds: K[], onItems: (items: Extract<LiveItem, { kind: K }>[]) => void): void {
  const live = useContext(LiveContext);
  const handler = useRef(onItems);
  handler.current = onItems;
  const key = kinds.join(',');
  useEffect(() => {
    if (!live) return;
    const wanted = new Set<string>(key.split(','));
    return live.subscribe((items) => {
      const mine = items.filter((i) => wanted.has(i.kind)) as Extract<LiveItem, { kind: K }>[];
      if (mine.length) handler.current(mine);
    });
  }, [live, key]);
}

/** Runs `fn` at most once per `ms` after a burst of calls. */
export function useDebounced(fn: () => void, ms: number): () => void {
  const timer = useRef<number | undefined>(undefined);
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return () => {
    if (timer.current !== undefined) return;
    timer.current = window.setTimeout(() => {
      timer.current = undefined;
      latest.current();
    }, ms);
  };
}

/** Polls `fn` every `ms` while mounted, and once immediately. */
export function useInterval(fn: () => void, ms: number): void {
  const latest = useRef(fn);
  latest.current = fn;
  useEffect(() => {
    latest.current();
    const id = window.setInterval(() => latest.current(), ms);
    return () => window.clearInterval(id);
  }, [ms]);
}
