/**
 * Evidence is written to disk and may be published in a findings report, so it
 * is scrubbed before it leaves the runner: secrets are redacted, values JSON
 * cannot represent are converted, and size is bounded.
 */

const SENSITIVE_KEY =
  /(private[-_]?key|secret|mnemonic|seed[-_]?phrase|keypair|authorization|api[-_]?key|access[-_]?token|auth[-_]?token|bearer|password|cookie)/i;

const MAX_DEPTH = 8;
const MAX_STRING = 4096;
const MAX_ARRAY = 200;

export const REDACTED = "[redacted]";

export function sanitize(
  value: unknown,
  depth = 0,
  seen: WeakSet<object> = new WeakSet(),
): unknown {
  if (value === null || value === undefined) return null;

  switch (typeof value) {
    case "string":
      return value.length > MAX_STRING
        ? `${value.slice(0, MAX_STRING)}…[+${value.length - MAX_STRING} chars]`
        : value;
    case "number":
      return Number.isFinite(value) ? value : String(value);
    case "boolean":
      return value;
    case "bigint":
      return value.toString();
    case "function":
    case "symbol":
      return `[${typeof value}]`;
  }

  const obj = value as object;
  if (obj instanceof Error) return { name: obj.name, message: obj.message };
  if (obj instanceof Uint8Array) return `[bytes:${obj.length}]`;
  if (obj instanceof Date) return obj.toISOString();
  if (seen.has(obj)) return "[circular]";
  if (depth >= MAX_DEPTH) return "[truncated]";
  seen.add(obj);

  if (Array.isArray(obj)) {
    const items = obj.slice(0, MAX_ARRAY).map((v) => sanitize(v, depth + 1, seen));
    if (obj.length > MAX_ARRAY) items.push(`[+${obj.length - MAX_ARRAY} items]`);
    return items;
  }

  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(obj)) {
    out[key] = SENSITIVE_KEY.test(key) ? REDACTED : sanitize(v, depth + 1, seen);
  }
  return out;
}
