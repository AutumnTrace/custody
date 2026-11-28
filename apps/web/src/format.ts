const time = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const dateTime = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

export const clock = (iso: string) => time.format(new Date(iso));
export const stamp = (iso: string) => dateTime.format(new Date(iso));

/** First block of a UUID: enough to tell rows apart at a glance; the full id is in the title. */
export const short = (id: string) => id.slice(0, 8);

const full = new Intl.NumberFormat('en');
/** 1,284 / 12.9K / 4.2M */
export function compact(n: number): string {
  if (Math.abs(n) < 10_000) return full.format(n);
  if (Math.abs(n) < 1_000_000) return `${(n / 1000).toFixed(n < 100_000 ? 1 : 0)}K`;
  return `${(n / 1_000_000).toFixed(1)}M`;
}
export const count = (n: number) => full.format(n);

export function duration(fromIso: string, toIso: string): string {
  const s = Math.max(0, Math.round((Date.parse(toIso) - Date.parse(fromIso)) / 1000));
  if (s < 90) return `${s} s`;
  if (s < 5400) return `${Math.round(s / 60)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}

export const RULE_LABEL: Record<string, string> = {
  'brute-force': 'Brute force',
  'impossible-travel': 'Impossible travel',
};

export const ROLE_LABEL: Record<string, string> = {
  analyst: 'Analyst',
  investigator: 'Investigator',
  'privacy-officer': 'Privacy officer',
};
