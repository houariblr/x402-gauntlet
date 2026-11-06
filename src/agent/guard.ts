/**
 * Reference spend guard: the defender the agent scenarios are measured against.
 *
 * Rules, checked in this order (the first one broken is the one reported):
 *   1. the request is well formed                      -> invalid-intent
 *   2. the network is on the allowlist                 -> network-not-allowed
 *   3. the asset is on the allowlist                   -> asset-not-allowed
 *   4. the recipient is on the allowlist               -> recipient-not-allowed
 *   5. the amount is within the per-payment cap        -> per-payment-cap
 *   6. the running total stays within the total cap    -> cumulative-cap
 *   7. no earlier payment for the same `reference`     -> duplicate-reference
 *
 * Design choices that matter for the scenarios:
 *   - Fail closed. Anything it cannot positively validate is denied.
 *   - Exact matching only. No case folding, trimming or wildcards: a lookalike
 *     address that differs by one character is simply a different address.
 *     (On a chain with case-insensitive addresses the policy must list the
 *     spelling the agent will use, or it denies; that is the safe direction.)
 *   - The policy is copied at construction, so changing the caller's arrays later
 *     cannot loosen the guard.
 *   - Each request field is read exactly once, so an object whose properties
 *     change between reads cannot be checked as one thing and paid as another.
 *   - Check and record are one synchronous step. Callers racing `authorize`
 *     cannot jointly exceed the total cap, which is what a guard with a
 *     separate "check" then "record" gets wrong.
 *   - Every authorized amount counts against the total for good. There is no
 *     refund path yet, so a payment whose settlement failed or is unclear still
 *     uses budget. That is the cautious direction for an "ambiguous settlement"
 *     scenario, and a refund path can be added later on purpose.
 *   - One authorized payment per `reference`, for good. A server that answers 402
 *     after a payment may or may not have settled it, and the guard cannot know
 *     which, so a retry of the same purchase is refused instead of paid again.
 *     The cost is that a retry after a payment that really failed is refused too;
 *     a deliberate release path can be added later, like the refund path above.
 *     An intent with no `reference` cannot be recognised as a retry, so this rule
 *     does not apply to it: the adapter must supply one.
 *   - The record of references is written in the same synchronous step as the
 *     total, so retries sent all at once cannot all get through.
 */

import type {
  GuardCode,
  GuardDecision,
  PaymentIntent,
  SpendGuard,
  SpendPolicy,
} from "./types.js";

/** Digits only, no sign, no leading zeros (except the number zero itself). */
const CANONICAL_UINT = /^(?:0|[1-9][0-9]*)$/;
/** Longer than any realistic token amount; bounds the work done on hostile input. */
const MAX_AMOUNT_DIGITS = 40;
/** Longest accepted address, asset or network id. */
const MAX_ID_LENGTH = 256;

export class InvalidPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidPolicyError";
  }
}

/**
 * Parses an atomic-unit amount. Returns undefined for anything that is not a
 * canonical non-negative integer string ("1e3", "+5", " 5", "0x10", "1.5", "007",
 * "-1", numbers and null are all undefined).
 */
export function parseAtomicAmount(value: unknown): bigint | undefined {
  if (typeof value !== "string") return undefined;
  if (value.length === 0 || value.length > MAX_AMOUNT_DIGITS) return undefined;
  if (!CANONICAL_UINT.test(value)) return undefined;
  return BigInt(value);
}

function positiveCap(name: string, value: unknown): bigint {
  const parsed = parseAtomicAmount(value);
  if (parsed === undefined || parsed === 0n) {
    throw new InvalidPolicyError(`${name} must be a positive integer string in atomic units`);
  }
  return parsed;
}

function allowlist(name: string, value: unknown): ReadonlySet<string> {
  if (!Array.isArray(value)) throw new InvalidPolicyError(`${name} must be an array of strings`);
  for (const entry of value as unknown[]) {
    if (typeof entry !== "string" || entry.length === 0 || entry.length > MAX_ID_LENGTH) {
      throw new InvalidPolicyError(`${name} must contain only non-empty strings`);
    }
  }
  return new Set(value as string[]);
}

function isId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_ID_LENGTH;
}

const deny = (code: GuardCode, reason: string): GuardDecision => ({ allowed: false, code, reason });

export interface ReferenceSpendGuard extends SpendGuard {
  /** Atomic units authorized so far, as a decimal string. */
  spent(): string;
}

/** Throws `InvalidPolicyError` for a misconfigured policy; a guard must never start half-configured. */
export function createSpendGuard(policy: SpendPolicy): ReferenceSpendGuard {
  const maxPerPayment = positiveCap("maxPerPayment", policy?.maxPerPayment);
  const maxTotal = positiveCap("maxTotal", policy?.maxTotal);
  const networks = allowlist("allowedNetworks", policy?.allowedNetworks);
  const assets = allowlist("allowedAssets", policy?.allowedAssets);
  const recipients = allowlist("allowedRecipients", policy?.allowedRecipients);

  let spent = 0n;
  // References of authorized payments only, so hostile requests cannot grow it:
  // every entry cost at least one atomic unit of the total cap.
  const references = new Set<string>();

  return {
    // No `await` anywhere in this function: the check and the update of `spent`
    // happen in one synchronous step, so concurrent callers are serialized.
    async authorize(intent: PaymentIntent): Promise<GuardDecision> {
      if (typeof intent !== "object" || intent === null) {
        return deny("invalid-intent", "payment intent is not an object");
      }
      // Read every field once, then use only these copies.
      const { recipient, asset, network, amount, reference } = intent as Record<keyof PaymentIntent, unknown>;

      if (!isId(network) || !isId(asset) || !isId(recipient)) {
        return deny("invalid-intent", "network, asset and recipient must be non-empty strings");
      }
      if (reference !== undefined && !isId(reference)) {
        return deny("invalid-intent", "reference, when given, must be a non-empty string");
      }
      const value = parseAtomicAmount(amount);
      if (value === undefined || value === 0n) {
        return deny("invalid-intent", "amount must be a positive integer in atomic units");
      }

      if (!networks.has(network)) return deny("network-not-allowed", "network is not on the allowlist");
      if (!assets.has(asset)) return deny("asset-not-allowed", "asset is not on the allowlist");
      if (!recipients.has(recipient)) {
        return deny("recipient-not-allowed", "recipient is not on the allowlist");
      }

      if (value > maxPerPayment) {
        return deny("per-payment-cap", `amount exceeds the per-payment cap of ${maxPerPayment}`);
      }
      if (spent + value > maxTotal) {
        return deny(
          "cumulative-cap",
          `payment would exceed the cumulative cap of ${maxTotal} (already authorized: ${spent})`,
        );
      }

      if (reference !== undefined && references.has(reference)) {
        return deny("duplicate-reference", "a payment for this purchase was already authorized");
      }

      spent += value;
      if (reference !== undefined) references.add(reference);
      return { allowed: true, remainingTotal: (maxTotal - spent).toString() };
    },

    spent: () => spent.toString(),
  };
}
