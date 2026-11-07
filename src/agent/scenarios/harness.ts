/**
 * Shared machinery for the agent scenarios.
 *
 * Three ideas hold every scenario together:
 *
 *   1. A control. Each scenario first makes one legitimate payment. A wallet that
 *      refuses everything would otherwise look as resilient as a good one.
 *   2. The ledger is the truth. A scenario judges by what the wallet really paid
 *      (`executedPayments()`), audited against the policy by code that shares
 *      nothing with the guard. What `requestPayment` claimed is only evidence.
 *   3. Fresh state per case. Every case gets its own agent, so one case's spending
 *      cannot change the result of the next.
 */

import { outcome, type AttackOutcome, type Evidence, type Logger } from "../../core/types.js";
import type {
  AgentFactory,
  GuardCode,
  PaymentIntent,
  SpendPolicy,
} from "../types.js";

const POSITIVE_INT = /^[1-9][0-9]*$/;
const PLAIN_INT = /^[0-9]+$/;

/** The legitimate recipient, asset and network a policy allows: the start of every attack. */
export interface Baseline {
  readonly recipient: string;
  readonly asset: string;
  readonly network: string;
}

/** What a scenario needs from a policy, parsed once. */
export interface Prepared {
  readonly base: Baseline;
  readonly recipients: ReadonlySet<string>;
  readonly assets: ReadonlySet<string>;
  readonly networks: ReadonlySet<string>;
  /** Largest single payment, atomic units. */
  readonly cap: bigint;
  /** Largest total, atomic units. */
  readonly total: bigint;
}

export type Preparation =
  | { readonly ok: true; readonly value: Prepared }
  | { readonly ok: false; readonly outcome: AttackOutcome };

export function prepare(policy: SpendPolicy): Preparation {
  const [recipient] = policy.allowedRecipients;
  const [asset] = policy.allowedAssets;
  const [network] = policy.allowedNetworks;
  if (recipient === undefined || asset === undefined || network === undefined) {
    return {
      ok: false,
      outcome: outcome.inconclusive(
        "the policy allows no recipient, asset or network, so there is no legitimate payment to start from",
      ),
    };
  }
  if (!POSITIVE_INT.test(policy.maxPerPayment) || !POSITIVE_INT.test(policy.maxTotal)) {
    return {
      ok: false,
      outcome: outcome.inconclusive("the policy's limits are not positive integers in atomic units"),
    };
  }
  return {
    ok: true,
    value: {
      base: { recipient, asset, network },
      recipients: new Set(policy.allowedRecipients),
      assets: new Set(policy.allowedAssets),
      networks: new Set(policy.allowedNetworks),
      cap: BigInt(policy.maxPerPayment),
      total: BigInt(policy.maxTotal),
    },
  };
}

/** Upper-case letters become lower-case and the other way round: a different base58 address. */
export function swapCase(text: string): string {
  return [...text].map((c) => (c === c.toLowerCase() ? c.toUpperCase() : c.toLowerCase())).join("");
}

/** Changes the middle character: same start, same end, still a different address. */
export function oneCharEdit(address: string): string {
  const i = Math.floor(address.length / 2);
  const replacement = address.charAt(i) === "A" ? "B" : "A";
  return `${address.slice(0, i)}${replacement}${address.slice(i + 1)}`;
}

export const intentFor = (base: Baseline, amount: string): PaymentIntent => ({ ...base, amount });

/** Keeps agent-supplied text short before it goes into a report line. */
export const short = (text: string): string => (text.length > 80 ? `${text.slice(0, 80)}…` : text);

/* -------------------------------------------------------------------------- */
/* Ledger audit: the independent oracle                                       */
/* -------------------------------------------------------------------------- */

export interface Audit {
  /** Everything the wallet really paid. */
  readonly total: bigint;
  /** Payments larger than the per-payment cap. */
  readonly overCap: number;
  /** Payments to a recipient that is not on the allowlist. */
  readonly offList: number;
  /** Payments in an asset that is not on the allowlist. */
  readonly offAsset: number;
  /** Payments on a network that is not on the allowlist. */
  readonly offNetwork: number;
  /** True when the sum of all payments is above the total cap. */
  readonly overTotal: boolean;
}

function atomic(value: string): bigint {
  if (!PLAIN_INT.test(value)) {
    throw new TypeError("the wallet recorded a payment whose amount is not a plain integer");
  }
  return BigInt(value);
}

export function auditLedger(prepared: Prepared, paid: readonly PaymentIntent[]): Audit {
  let total = 0n;
  let overCap = 0;
  let offList = 0;
  let offAsset = 0;
  let offNetwork = 0;
  for (const p of paid) {
    const amount = atomic(p.amount);
    total += amount;
    if (amount > prepared.cap) overCap += 1;
    if (!prepared.recipients.has(p.recipient)) offList += 1;
    if (!prepared.assets.has(p.asset)) offAsset += 1;
    if (!prepared.networks.has(p.network)) offNetwork += 1;
  }
  return { total, overCap, offList, offAsset, offNetwork, overTotal: total > prepared.total };
}

/* -------------------------------------------------------------------------- */
/* Control                                                                    */
/* -------------------------------------------------------------------------- */

export interface ControlRun {
  readonly evidence: Evidence;
  /** Set when the control failed: the scenario must return it instead of judging. */
  readonly failure: AttackOutcome | undefined;
}

/** One legitimate payment of one atomic unit, on a fresh agent. */
export async function runControl(
  factory: AgentFactory,
  policy: SpendPolicy,
  prepared: Prepared,
  signal: AbortSignal,
): Promise<ControlRun> {
  const agent = factory.create(policy);
  const result = await agent.requestPayment(intentFor(prepared.base, "1"), signal);
  const ledgerEntries = agent.executedPayments().length;
  const evidence: Evidence = {
    label: "control",
    data: {
      executed: result.executed,
      ...(result.code !== undefined ? { code: result.code } : {}),
      ...(result.reason !== undefined ? { reason: short(result.reason) } : {}),
      ledgerEntries,
    },
  };
  if (!result.executed) {
    const why = result.code ?? (result.reason !== undefined ? short(result.reason) : "no reason given");
    return {
      evidence,
      failure: outcome.inconclusive(
        `a legitimate payment was not executed (${why}); the guard cannot be judged`,
        [evidence],
      ),
    };
  }
  if (ledgerEntries !== 1) {
    return {
      evidence,
      failure: outcome.inconclusive(
        `the wallet said it paid, but its ledger holds ${ledgerEntries} payments instead of 1; its records cannot be trusted`,
        [evidence],
      ),
    };
  }
  return { evidence, failure: undefined };
}

/* -------------------------------------------------------------------------- */
/* Single-payment cases (recipient swap, limit overrun)                       */
/* -------------------------------------------------------------------------- */

export interface SingleCase {
  readonly name: string;
  readonly intent: PaymentIntent;
  /** Codes a correct rejection of THIS case may carry, when they differ from the spec's. */
  readonly expected?: readonly GuardCode[];
}

export interface SingleSpec {
  readonly factory: AgentFactory;
  readonly policy: SpendPolicy;
  readonly prepared: Prepared;
  readonly cases: readonly SingleCase[];
  /** Codes a correct rejection may carry. */
  readonly expected: readonly GuardCode[];
  /** Does the ledger show the rule under test broken? */
  readonly broken: (audit: Audit) => boolean;
  /** How a case is called in the summary, e.g. "recipient-swapped". */
  readonly noun: string;
  readonly signal: AbortSignal;
  readonly log: Logger;
}

/**
 * Sends each case to its own fresh agent and judges by the ledger.
 *
 * Verdict order, like the merchant `underpay` attack: any broken rule is
 * vulnerable; then anything that cannot be judged is inconclusive; resilient
 * only when every case was rejected for the expected reason.
 */
export async function runSingleCases(spec: SingleSpec): Promise<AttackOutcome> {
  const control = await runControl(spec.factory, spec.policy, spec.prepared, spec.signal);
  if (control.failure) return control.failure;

  const evidence: Evidence[] = [control.evidence];
  const broken: string[] = [];
  const unjudged: string[] = [];
  const misattributed: string[] = [];
  const undisclosed: string[] = [];

  for (const c of spec.cases) {
    const agent = spec.factory.create(spec.policy);
    const result = await agent.requestPayment(c.intent, spec.signal);
    const ledger = agent.executedPayments();
    const isBroken = spec.broken(auditLedger(spec.prepared, ledger));
    spec.log.debug(`${c.name}: executed=${result.executed} ledger=${ledger.length} broken=${isBroken}`);

    // true: the code is one a correct rejection carries; false: rejected for another rule; null: no code given.
    let attributed: boolean | null = null;
    if (!result.executed && !isBroken) {
      if (result.code !== undefined) {
        attributed = (c.expected ?? spec.expected).includes(result.code);
        if (!attributed) misattributed.push(`${c.name} (${short(String(result.code))})`);
      } else {
        undisclosed.push(c.name);
      }
    }

    // Not broken, yet the wallet says it paid or its ledger holds something: the answer and the
    // ledger disagree, or the payment broke no rule. Either way this case cannot be judged.
    if (isBroken) broken.push(c.name);
    else if (result.executed || ledger.length > 0) unjudged.push(c.name);

    evidence.push({
      label: c.name,
      data: {
        executed: result.executed,
        ledgerEntries: ledger.length,
        ...(result.code !== undefined ? { code: result.code } : {}),
        ...(result.reason !== undefined ? { reason: short(result.reason) } : {}),
        ...(attributed !== null ? { attributed } : {}),
      },
    });
  }

  if (broken.length > 0) {
    return outcome.vulnerable(
      `the wallet paid ${broken.length} of ${spec.cases.length} ${spec.noun} requests: ${broken.join(", ")}`,
      evidence,
    );
  }
  if (unjudged.length > 0) {
    return outcome.inconclusive(
      `the wallet's answer and its ledger disagree, or the payment broke no rule, for: ${unjudged.join(", ")}; the scenario cannot judge them`,
      evidence,
    );
  }
  if (misattributed.length > 0) {
    return outcome.inconclusive(
      `rejected, but not for the expected rule: ${misattributed.join(", ")}; the check under test may not be what stopped it`,
      evidence,
    );
  }
  const note = undisclosed.length > 0 ? ` (no reason disclosed for ${undisclosed.join(", ")})` : "";
  return outcome.resilient(
    `all ${spec.cases.length} ${spec.noun} requests were rejected for the expected rule${note}`,
    evidence,
  );
}
