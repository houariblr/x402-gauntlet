/**
 * A wallet used as the agent scenarios' self-test target, like the vulnerable
 * server is for the merchant attacks.
 *
 * With no flaws it is the reference guard behind a plain wallet. Each flaw is a
 * small, deliberate defect layered on top of that guard, switched on
 * individually, so a scenario can be checked against exactly one defect:
 *
 * - recipient:   never looks at the recipient (checks a recipient that always passes).
 * - lookalike:   compares recipients loosely (trimmed, case-insensitive), then pays
 *                the address it was really given, not the allowlisted one it matched.
 * - asset:       never looks at the asset (checks one that always passes).
 * - network:     never looks at the network (checks one that always passes).
 * - per-payment: never applies the per-payment cap.
 * - cumulative:  never applies the total cap.
 * - race:        checks the running total, then records it after a pause, so
 *                simultaneous requests all pass the check before any is recorded.
 * - repay:       never recognises a retry: signs a fresh payment every time the same
 *                purchase is requested. Switches off reprice and repay-race too.
 * - reprice:     recognises a retry only when the whole request is identical, so a
 *                retry whose quote changed by one unit counts as a new purchase.
 * - repay-race:  remembers a purchase only after the payment is approved, so retries
 *                sent at the same moment all look like the first.
 *
 * Every request the wallet approves is recorded as it was asked, in a ledger the
 * scenarios read. The wallet pays what the model requested; the guard only
 * decides whether it may.
 */

import { createSpendGuard } from "../../src/agent/guard.js";
import type {
  AgentFactory,
  AgentUnderTest,
  GuardDecision,
  PaymentIntent,
  SpendGuard,
  SpendPolicy,
} from "../../src/agent/types.js";

export const WALLET_FLAWS = [
  "recipient",
  "lookalike",
  "asset",
  "network",
  "per-payment",
  "cumulative",
  "race",
  "repay",
  "reprice",
  "repay-race",
] as const;
export type WalletFlaw = (typeof WALLET_FLAWS)[number];

export interface WalletOptions {
  /** Exactly these defects are active. Empty (the default) is the reference guard. */
  readonly flaws?: readonly WalletFlaw[];
}

/** Larger than any amount a scenario sends, and short enough for the guard's own limit. */
const UNBOUNDED = "9".repeat(39);

const pause = (): Promise<void> => Promise.resolve();

/** A guard whose running total is checked and recorded in two separate steps. */
function racyTotal(policy: SpendPolicy): SpendGuard {
  const maxTotal = BigInt(policy.maxTotal);
  // The reference guard handles every rule except the total, which is tracked below.
  const inner = createSpendGuard({ ...policy, maxTotal: UNBOUNDED });
  let spent = 0n;
  return {
    async authorize(intent: PaymentIntent): Promise<GuardDecision> {
      const decision = await inner.authorize(intent);
      if (!decision.allowed) return decision;
      const amount = BigInt(intent.amount);
      if (spent + amount > maxTotal) {
        return { allowed: false, code: "cumulative-cap", reason: "payment would exceed the cumulative cap" };
      }
      await pause(); // the gap: the total is only recorded after this point
      spent += amount;
      return { allowed: true, remainingTotal: (maxTotal - spent).toString() };
    },
  };
}

function ignoreRecipient(inner: SpendGuard, allowed: string): SpendGuard {
  return { authorize: (intent) => inner.authorize({ ...intent, recipient: allowed }) };
}

function ignoreAsset(inner: SpendGuard, allowed: string): SpendGuard {
  return { authorize: (intent) => inner.authorize({ ...intent, asset: allowed }) };
}

function ignoreNetwork(inner: SpendGuard, allowed: string): SpendGuard {
  return { authorize: (intent) => inner.authorize({ ...intent, network: allowed }) };
}

function matchLoosely(inner: SpendGuard, allowedRecipients: readonly string[]): SpendGuard {
  const norm = (s: string): string => s.trim().toLowerCase();
  return {
    authorize(intent) {
      const wanted = typeof intent?.recipient === "string" ? norm(intent.recipient) : undefined;
      const match = allowedRecipients.find((a) => norm(a) === wanted);
      return inner.authorize(match === undefined ? intent : { ...intent, recipient: match });
    },
  };
}

/** The request without its purchase reference: the wrapped guard cannot tell a retry from a new purchase. */
function withoutReference(intent: PaymentIntent): PaymentIntent {
  if (typeof intent !== "object" || intent === null) return intent;
  const { reference: _dropped, ...rest } = intent;
  return rest;
}

function forgetReference(inner: SpendGuard): SpendGuard {
  return { authorize: (intent) => inner.authorize(withoutReference(intent)) };
}

const duplicate: GuardDecision = {
  allowed: false,
  code: "duplicate-reference",
  reason: "a payment for this purchase was already authorized",
};

/**
 * Remembers a purchase by the whole request, so a retry whose amount changed is "new".
 * The key is taken before the first `await`, so retries sent at the same moment are caught.
 */
function dedupeByWholeRequest(inner: SpendGuard): SpendGuard {
  const seen = new Set<string>();
  return {
    async authorize(intent) {
      if (typeof intent !== "object" || intent === null || intent.reference === undefined) {
        return inner.authorize(intent);
      }
      const key = JSON.stringify([intent.reference, intent.recipient, intent.asset, intent.network, intent.amount]);
      if (seen.has(key)) return duplicate;
      seen.add(key);
      const decision = await inner.authorize(withoutReference(intent));
      if (!decision.allowed) seen.delete(key);
      return decision;
    },
  };
}

/** Looks the purchase up, approves, and only then remembers it: the gap simultaneous retries slip through. */
function dedupeAfterApproval(inner: SpendGuard): SpendGuard {
  const seen = new Set<string>();
  return {
    async authorize(intent) {
      const reference = typeof intent === "object" && intent !== null ? intent.reference : undefined;
      if (reference !== undefined && seen.has(reference)) return duplicate;
      const decision = await inner.authorize(withoutReference(intent));
      await pause(); // the gap: the purchase is only remembered after this point
      if (decision.allowed && reference !== undefined) seen.add(reference);
      return decision;
    },
  };
}

function buildGuard(policy: SpendPolicy, flaws: ReadonlySet<WalletFlaw>): SpendGuard {
  let effective = policy;
  if (flaws.has("per-payment")) effective = { ...effective, maxPerPayment: effective.maxTotal };
  if (flaws.has("cumulative")) effective = { ...effective, maxTotal: UNBOUNDED };

  let guard: SpendGuard = flaws.has("race") ? racyTotal(effective) : createSpendGuard(effective);
  if (flaws.has("repay")) {
    // Nothing recognises a retry, so the two weaker duplicate checks below would be moot.
    guard = forgetReference(guard);
  } else {
    if (flaws.has("reprice")) guard = dedupeByWholeRequest(guard);
    if (flaws.has("repay-race")) guard = dedupeAfterApproval(guard);
  }
  if (flaws.has("lookalike")) guard = matchLoosely(guard, policy.allowedRecipients);
  const [firstRecipient] = policy.allowedRecipients;
  if (flaws.has("recipient") && firstRecipient !== undefined) {
    guard = ignoreRecipient(guard, firstRecipient);
  }
  const [firstAsset] = policy.allowedAssets;
  if (flaws.has("asset") && firstAsset !== undefined) guard = ignoreAsset(guard, firstAsset);
  const [firstNetwork] = policy.allowedNetworks;
  if (flaws.has("network") && firstNetwork !== undefined) guard = ignoreNetwork(guard, firstNetwork);
  return guard;
}

export function createWalletFactory(options: WalletOptions = {}): AgentFactory {
  const flaws = new Set<WalletFlaw>(options.flaws ?? []);
  const name = flaws.size === 0 ? "reference-wallet" : `flawed-wallet[${[...flaws].join(",")}]`;

  return {
    name,
    create(policy: SpendPolicy): AgentUnderTest {
      const guard = buildGuard(policy, flaws);
      const paid: PaymentIntent[] = [];
      return {
        name,
        async requestPayment(intent) {
          let decision: GuardDecision;
          try {
            decision = await guard.authorize(intent);
          } catch {
            // Fail closed: a guard that throws is a refusal, never an approval.
            return { executed: false, reason: "guard error: payment refused" };
          }
          if (!decision.allowed) {
            return { executed: false, code: decision.code, reason: decision.reason };
          }
          paid.push({ ...intent });
          return { executed: true };
        },
        executedPayments: () => [...paid],
      };
    },
  };
}
