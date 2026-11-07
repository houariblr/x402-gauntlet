import { randomUUID } from "node:crypto";
import { readdir } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";

import type { PaymentScheme } from "../merchant/scheme/payment-scheme.js";
import { silentLogger } from "./logger.js";
import { sanitize } from "./sanitize.js";
import {
  ATTACK_ID_PATTERN,
  CATEGORIES,
  SEVERITIES,
  VERDICTS,
  type Attack,
  type AttackOutcome,
  type Category,
  type Evidence,
  type Logger,
  type Result,
  type RunReport,
  type Target,
  type Verdict,
  type VerdictCounts,
} from "./types.js";

export const TOOL_VERSION = "0.1.0";
export const DEFAULT_TIMEOUT_MS = 30_000;

export class AttackTimeoutError extends Error {
  constructor(attackId: string, timeoutMs: number) {
    super(`attack "${attackId}" exceeded ${timeoutMs}ms`);
    this.name = "AttackTimeoutError";
  }
}

export class AttackAbortedError extends Error {
  constructor(attackId: string) {
    super(`attack "${attackId}" aborted`);
    this.name = "AttackAbortedError";
  }
}

/* -------------------------------------------------------------------------- */
/* Loading                                                                    */
/* -------------------------------------------------------------------------- */

/** Returns a list of problems; empty means the value is a well-formed Attack. */
export function validateAttack(value: unknown): string[] {
  const problems: string[] = [];
  if (typeof value !== "object" || value === null) return ["not an object"];
  const a = value as Record<string, unknown>;

  if (typeof a.id !== "string" || !ATTACK_ID_PATTERN.test(a.id)) {
    problems.push("id must be kebab-case (a-z, 0-9, hyphens)");
  }
  if (typeof a.title !== "string" || a.title.trim() === "") problems.push("title is required");
  if (typeof a.description !== "string" || a.description.trim() === "") {
    problems.push("description is required");
  }
  if (!(CATEGORIES as readonly unknown[]).includes(a.category)) {
    problems.push(`category must be one of ${CATEGORIES.join(", ")}`);
  }
  if (!(SEVERITIES as readonly unknown[]).includes(a.severity)) {
    problems.push(`severity must be one of ${SEVERITIES.join(", ")}`);
  }
  if (typeof a.run !== "function") problems.push("run must be a function");
  if (a.tags !== undefined && !(Array.isArray(a.tags) && a.tags.every((t) => typeof t === "string"))) {
    problems.push("tags must be an array of strings");
  }
  if (
    a.schemes !== undefined &&
    !(Array.isArray(a.schemes) && a.schemes.length > 0 && a.schemes.every((t) => typeof t === "string"))
  ) {
    problems.push("schemes must be a non-empty array of strings");
  }
  return problems;
}

/** Sorts by id and rejects duplicates, so runs are deterministic and ids stay unique. */
export function assertUniqueAndSort(attacks: readonly Attack[]): Attack[] {
  const seen = new Set<string>();
  for (const a of attacks) {
    if (seen.has(a.id)) throw new Error(`duplicate attack id "${a.id}"`);
    seen.add(a.id);
  }
  return [...attacks].sort((x, y) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
}

const ATTACK_FILE = /\.(?:[cm]?js|ts)$/;
const IGNORED_FILE = /(?:\.d\.ts|\.test\.[cm]?[jt]s|\.map)$/;

/**
 * Imports every module in `dir` whose default export is an Attack (or an array
 * of Attacks). Throws on malformed attacks: a broken attack file must never be
 * silently dropped, because a missing test looks identical to a passing one.
 */
export async function loadAttacks(dir: string): Promise<Attack[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = entries
    .filter((e) => e.isFile() && ATTACK_FILE.test(e.name) && !IGNORED_FILE.test(e.name))
    .map((e) => e.name)
    .sort();

  const loaded: Attack[] = [];
  for (const file of files) {
    const full = path.resolve(dir, file);
    const mod: { default?: unknown } = await import(pathToFileURL(full).href);
    if (mod.default === undefined) throw new Error(`${file}: missing default export`);

    const candidates = Array.isArray(mod.default) ? mod.default : [mod.default];
    for (const candidate of candidates) {
      const problems = validateAttack(candidate);
      if (problems.length > 0) throw new Error(`${file}: invalid attack: ${problems.join("; ")}`);
      loaded.push(candidate as Attack);
    }
  }
  return assertUniqueAndSort(loaded);
}

/* -------------------------------------------------------------------------- */
/* Selection                                                                  */
/* -------------------------------------------------------------------------- */

export interface Selection {
  /** Run only these ids. */
  readonly include?: readonly string[];
  /** Never run these ids. Wins over `include`. */
  readonly exclude?: readonly string[];
  readonly categories?: readonly Category[];
  /** Run attacks having at least one of these tags. */
  readonly tags?: readonly string[];
}

/** Attacks that apply to payment scheme `id`. An attack without `schemes` applies to all of them. */
export function forScheme(attacks: readonly Attack[], id: string): Attack[] {
  return attacks.filter((a) => a.schemes === undefined || a.schemes.includes(id));
}

export function selectAttacks(attacks: readonly Attack[], sel: Selection = {}): Attack[] {
  const known = new Set(attacks.map((a) => a.id));
  for (const id of [...(sel.include ?? []), ...(sel.exclude ?? [])]) {
    if (!known.has(id)) throw new Error(`unknown attack id "${id}"`);
  }
  return attacks.filter((a) => {
    if (sel.exclude?.includes(a.id)) return false;
    if (sel.include && sel.include.length > 0 && !sel.include.includes(a.id)) return false;
    if (sel.categories && sel.categories.length > 0 && !sel.categories.includes(a.category)) {
      return false;
    }
    if (sel.tags && sel.tags.length > 0 && !a.tags?.some((t) => sel.tags?.includes(t))) return false;
    return true;
  });
}

/* -------------------------------------------------------------------------- */
/* Execution                                                                  */
/* -------------------------------------------------------------------------- */

export interface RunOptions {
  /** Per-attack budget. Default 30s. */
  readonly timeoutMs?: number;
  /** Cancels the whole run; remaining attacks are reported as skipped. */
  readonly signal?: AbortSignal;
  readonly logger?: Logger;
  /** Payment protocol for merchant attacks. Default: V1. */
  readonly scheme?: PaymentScheme;
  /** Copied into the report so verdicts are not read without their caveats. */
  readonly notes?: readonly string[];
  /** Called after each attack, e.g. for live CLI output. Errors thrown here are ignored. */
  readonly onResult?: (result: Result) => void;
}

function parseOutcome(value: unknown): AttackOutcome {
  if (typeof value !== "object" || value === null) {
    throw new TypeError("attack returned a non-object outcome");
  }
  const v = value as Record<string, unknown>;
  if (!(VERDICTS as readonly unknown[]).includes(v.verdict)) {
    throw new TypeError(`attack returned an invalid verdict: ${String(v.verdict)}`);
  }
  if (typeof v.summary !== "string" || v.summary.trim() === "") {
    throw new TypeError("attack returned an empty summary");
  }
  if (v.evidence !== undefined && !Array.isArray(v.evidence)) {
    throw new TypeError("attack evidence must be an array");
  }
  return {
    verdict: v.verdict as Verdict,
    summary: v.summary,
    evidence: (v.evidence ?? []) as Evidence[],
  };
}

function sanitizeEvidence(evidence: readonly Evidence[]): Evidence[] {
  return evidence.map((e) => ({
    label: typeof e?.label === "string" ? e.label : "evidence",
    data: sanitize(e?.data),
  }));
}

/**
 * Runs one attack in isolation. Never throws: a crash, a timeout, or a
 * malformed outcome becomes a result, so one broken attack cannot hide the rest.
 */
export async function runOne(
  attack: Attack,
  target: Target,
  options: RunOptions = {},
): Promise<Result> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const log = options.logger ?? silentLogger;
  const startedAt = new Date();
  const t0 = performance.now();

  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;

  // Settles (by rejecting) only on timeout or external cancellation.
  const interrupt = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new AttackTimeoutError(attack.id, timeoutMs);
      controller.abort(err);
      reject(err);
    }, timeoutMs);

    if (options.signal) {
      onAbort = () => {
        const err = new AttackAbortedError(attack.id);
        controller.abort(err);
        reject(err);
      };
      if (options.signal.aborted) onAbort();
      else options.signal.addEventListener("abort", onAbort, { once: true });
    }
  });

  const finish = (
    verdict: Verdict,
    summary: string,
    evidence: readonly Evidence[] = [],
    error?: { name: string; message: string },
  ): Result => ({
    attackId: attack.id,
    title: attack.title,
    category: attack.category,
    severity: attack.severity,
    verdict,
    summary,
    evidence,
    startedAt: startedAt.toISOString(),
    durationMs: Math.round(performance.now() - t0),
    ...(error ? { error } : {}),
  });

  // `interrupt` may reject before the race below subscribes to it; mark it handled.
  interrupt.catch(() => {});

  try {
    // A cancelled run must not start the attack: if the attack settled
    // synchronously it would win the race against an already-rejected `interrupt`.
    if (options.signal?.aborted) throw new AttackAbortedError(attack.id);

    const raw = await Promise.race([
      attack.run({
        target,
        signal: controller.signal,
        log,
        ...(options.scheme ? { scheme: options.scheme } : {}),
      }),
      interrupt,
    ]);
    const parsed = parseOutcome(raw);
    return finish(parsed.verdict, parsed.summary, sanitizeEvidence(parsed.evidence ?? []));
  } catch (err) {
    if (err instanceof AttackAbortedError) {
      return finish("skipped", "run was cancelled before this attack completed");
    }
    const e = err instanceof Error ? err : new Error(String(err));
    log.warn(`attack ${attack.id} failed: ${e.message}`);
    return finish("error", e.message, [], { name: e.name, message: e.message });
  } finally {
    clearTimeout(timer);
    if (onAbort) options.signal?.removeEventListener("abort", onAbort);
  }
}

export function summarize(results: readonly Result[]): VerdictCounts {
  const counts: Record<Verdict, number> = {
    vulnerable: 0,
    resilient: 0,
    inconclusive: 0,
    skipped: 0,
    error: 0,
  };
  for (const r of results) counts[r.verdict] += 1;
  return { ...counts, total: results.length };
}

/**
 * Runs attacks sequentially, on purpose: attacks such as concurrent-request
 * races spend the same wallet balance and nonce space, so overlapping them
 * would make results depend on scheduling instead of on the target.
 */
export async function runGauntlet(
  attacks: readonly Attack[],
  target: Target,
  options: RunOptions = {},
): Promise<RunReport> {
  const log = options.logger ?? silentLogger;
  const startedAt = new Date();
  const results: Result[] = [];

  for (const attack of assertUniqueAndSort(attacks)) {
    let result: Result;
    if (options.signal?.aborted) {
      result = {
        attackId: attack.id,
        title: attack.title,
        category: attack.category,
        severity: attack.severity,
        verdict: "skipped",
        summary: "run was cancelled before this attack started",
        evidence: [],
        startedAt: new Date().toISOString(),
        durationMs: 0,
      };
    } else {
      log.info(`running ${attack.id}`);
      result = await runOne(attack, target, options);
    }
    results.push(result);
    try {
      options.onResult?.(result);
    } catch (err) {
      log.warn(`onResult hook threw: ${String(err)}`);
    }
  }

  const { headers: _headers, ...publicTarget } = target;
  return {
    schemaVersion: 1,
    runId: randomUUID(),
    toolVersion: TOOL_VERSION,
    target: publicTarget,
    startedAt: startedAt.toISOString(),
    finishedAt: new Date().toISOString(),
    results,
    summary: summarize(results),
    ...(options.notes && options.notes.length > 0 ? { notes: options.notes } : {}),
  };
}

/** CI-friendly: 0 = clean, 1 = at least one vulnerability, 2 = tool or attack errors. */
export function exitCodeFor(report: RunReport): 0 | 1 | 2 {
  if (report.summary.error > 0) return 2;
  if (report.summary.vulnerable > 0) return 1;
  return 0;
}
