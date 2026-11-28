import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react';

/** Native <dialog> with showModal(): focus is trapped and Esc closes it. */
export function Dialog({ open, onClose, labelledBy, children }: { open: boolean; onClose: () => void; labelledBy: string; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} aria-labelledby={labelledBy} onClose={onClose} onCancel={onClose}>
      {open ? children : null}
    </dialog>
  );
}

type Status = 'good' | 'warning' | 'serious' | 'critical';

/** Status always ships as icon + label; the color never carries meaning alone. */
export function StatusBadge({ status, label }: { status: Status; label: string }) {
  return (
    <span className="badge" data-status={status}>
      <StatusIcon status={status} />
      {label}
    </span>
  );
}

function StatusIcon({ status }: { status: Status }) {
  const fill = `var(--${status})`;
  if (status === 'good') {
    return (
      <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
        <circle cx="6" cy="6" r="6" fill={fill} />
        <path d="M3.4 6.2 5.2 8l3.4-3.8" fill="none" stroke="#fff" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    );
  }
  if (status === 'critical') {
    return (
      <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
        <path d="M6 .6 11.4 10.8H.6Z" fill={fill} />
        <path d="M6 4.2v3" stroke="#fff" strokeWidth="1.5" strokeLinecap="round" />
        <circle cx="6" cy="9" r=".8" fill="#fff" />
      </svg>
    );
  }
  return (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true">
      <rect x="1" y="1" width="10" height="10" rx="2" transform="rotate(45 6 6)" fill={fill} />
      <path d="M6 3.4v3" stroke={status === 'warning' ? '#0b0b0b' : '#fff'} strokeWidth="1.5" strokeLinecap="round" />
      <circle cx="6" cy="8.3" r=".8" fill={status === 'warning' ? '#0b0b0b' : '#fff'} />
    </svg>
  );
}

export function OutcomeBadge({ outcome }: { outcome: 'success' | 'failure' }) {
  return outcome === 'success' ? <StatusBadge status="good" label="success" /> : <StatusBadge status="critical" label="failure" />;
}

export function SeverityBadge({ severity }: { severity: 'medium' | 'high' }) {
  return severity === 'high' ? <StatusBadge status="critical" label="high" /> : <StatusBadge status="warning" label="medium" />;
}

export function ErasedTag() {
  return (
    <span className="erased-tag">
      <svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true">
        <rect x="2" y="5" width="8" height="6" rx="1.5" fill="none" stroke="currentColor" strokeWidth="1.4" />
        <path d="M4 5V3.6a2 2 0 0 1 4 0V5" fill="none" stroke="currentColor" strokeWidth="1.4" />
        <path d="M1 11 11 1" stroke="currentColor" strokeWidth="1.4" />
      </svg>
      erased
    </span>
  );
}

/** Width of an element, tracked with ResizeObserver. */
export function useWidth<T extends HTMLElement>(): [RefObject<T | null>, number] {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    setWidth(el.clientWidth);
    const ro = new ResizeObserver(([entry]) => entry && setWidth(entry.contentRect.width));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

export function ErrorLine({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p className="error" role="alert">
      {error instanceof Error ? error.message : String(error)}
    </p>
  );
}
