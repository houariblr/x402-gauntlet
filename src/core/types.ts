/**
 * Core contracts for x402-gauntlet.
 *
 * Every attack, on either side of the payment (merchant or agent), implements
 * `Attack` and returns an `AttackOutcome`. The runner turns outcomes into
 * `Result`s and aggregates them into a `RunReport`. Nothing in this file
 * performs I/O.
 */

/** What an attack concluded about the system under test. */
export const VERDICTS = [
  "vulnerable", // the attack succeeded: the system misbehaved
  "resilient", // the attack was correctly rejected or contained
  "inconclusive", // could not tell (e.g. target not reachable in the expected way)
  "skipped", // precondition missing, or the run was aborted
  "error", // the attack itself crashed, timed out, or returned garbage
] as const;
export type Verdict = (typeof VERDICTS)[number];

export const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CATEGORIES = ["merchant", "agent"] as const;
/** `merchant`: attacks a server that accepts x402 payments. `agent`: attacks a paying agent. */
export type Category = (typeof CATEGORIES)[number];

import type { PaymentScheme } from "../merchant/scheme/payment-scheme.js";

/** A paid HTTP resource under test. Agent scenarios may ignore everything but `name`. */
export interface Target {
  /** Human label used in reports. */
  readonly name: string;
  /** Origin only, e.g. `http://localhost:4021`. */
  readonly baseUrl: string;
  /** Path of the paid resource, e.g. `/weather`. */
  readonly resourcePath: string;
  /** Solana cluster the target settles on, e.g. `solana-devnet`. */
  readonly network?: string;
  /** Extra headers sent with every request. Never written to reports. */
  readonly headers?: Readonly<Record<string, string>>;
  /**
   * A path (query string allowed) on which this server is known to fail settlement of a valid
   * payment. Only the settlement attack uses it; without it that attack is skipped. It is a
   * property of the server under test (a local fixture's switch, or a route the owner knows), not
   * something x402 defines.
   */
  readonly failSettlementPath?: string;
}

export interface Logger {
  debug(message: string, data?: unknown): void;
  info(message: string, data?: unknown): void;
  warn(message: string, data?: unknown): void;
}

/** Everything an attack may depend on. Attacks must not reach for globals. */
export interface AttackContext {
  readonly target: Target;
  /** Aborted on timeout or cancellation. Attacks must pass it to every fetch. */
  readonly signal: AbortSignal;
  readonly log: Logger;
  /**
   * How merchant attacks build and send payments (V1 mock or V2 Solana). Absent means V1, so
   * contexts built before schemes existed keep working. Agent scenarios ignore it.
   */
  readonly scheme?: PaymentScheme;
}

/** A labelled observation backing a verdict (request, response, balances...). */
export interface Evidence {
  readonly label: string;
  readonly data: unknown;
}

/** What an attack returns. Build it with the `outcome` helpers. */
export interface AttackOutcome {
  readonly verdict: Verdict;
  /** One sentence a human can read in a report table. */
  readonly summary: string;
  readonly evidence?: readonly Evidence[];
}

/** kebab-case, stable forever: it appears in reports and CLI filters. */
export const ATTACK_ID_PATTERN = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export interface Attack {
  readonly id: string;
  readonly title: string;
  readonly category: Category;
  readonly severity: Severity;
  /** What is being tested and why it matters. */
  readonly description: string;
  readonly tags?: readonly string[];
  /** Payment schemes this attack applies to (`PaymentScheme.id`). Absent: all of them. */
  readonly schemes?: readonly string[];
  run(ctx: AttackContext): Promise<AttackOutcome>;
}

/** Identity helper that gives attack files full type inference and checking. */
export function defineAttack<const A extends Attack>(attack: A): A {
  return attack;
}

const make =
  (verdict: Verdict) =>
  (summary: string, evidence: readonly Evidence[] = []): AttackOutcome => ({
    verdict,
    summary,
    evidence,
  });

/** Ergonomic outcome constructors: `return outcome.vulnerable("replay accepted", [...])`. */
export const outcome = {
  vulnerable: make("vulnerable"),
  resilient: make("resilient"),
  inconclusive: make("inconclusive"),
  skipped: make("skipped"),
} as const;

/** An outcome plus the metadata the runner attaches. */
export interface Result {
  readonly attackId: string;
  readonly title: string;
  readonly category: Category;
  readonly severity: Severity;
  readonly verdict: Verdict;
  readonly summary: string;
  /** Already sanitized: safe to write to disk. */
  readonly evidence: readonly Evidence[];
  readonly startedAt: string; // ISO 8601
  readonly durationMs: number;
  readonly error?: { readonly name: string; readonly message: string };
}

export type VerdictCounts = Readonly<Record<Verdict, number>> & { readonly total: number };

export interface RunReport {
  readonly schemaVersion: 1;
  readonly runId: string;
  readonly toolVersion: string;
  /** Target without headers: credentials are never persisted. */
  readonly target: Omit<Target, "headers">;
  readonly startedAt: string;
  readonly finishedAt: string;
  readonly results: readonly Result[];
  readonly summary: VerdictCounts;
  /** Caveats a reader needs to interpret the verdicts (e.g. what a V2 run does not prove). */
  readonly notes?: readonly string[];
}
