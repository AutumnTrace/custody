/**
 * Canonical JSON for signing, following RFC 8785 (JCS) for the values an
 * envelope can hold: objects with keys sorted by UTF-16 code units, no
 * whitespace, ECMAScript number formatting, and JSON.stringify string escaping.
 *
 * Anything JSON can't represent the same way twice is rejected rather than
 * silently changed, so a signature never covers something the verifier will
 * read differently: undefined values, non-finite numbers, bigints, functions,
 * symbols and non-plain objects (Dates, Maps, class instances).
 */
export function canonicalize(value: unknown): string {
  return write(value, '$');
}

function write(value: unknown, path: string): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) throw new CanonicalError(`${path}: non-finite number`);
      // -0 serialises as 0 in JCS, which JSON.stringify already does.
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        return `[${value.map((item, i) => write(item, `${path}[${i}]`)).join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new CanonicalError(`${path}: only plain objects can be canonicalised`);
      }
      const entries = Object.entries(value as Record<string, unknown>);
      for (const [key, v] of entries) {
        if (v === undefined) throw new CanonicalError(`${path}.${key}: undefined is not JSON`);
      }
      // Default sort compares UTF-16 code units, which is what RFC 8785 asks for.
      entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
      return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${write(v, `${path}.${k}`)}`).join(',')}}`;
    }
    default:
      throw new CanonicalError(`${path}: ${typeof value} is not JSON`);
  }
}

export class CanonicalError extends Error {
  override name = 'CanonicalError';
}
