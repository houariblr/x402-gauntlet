/**
 * Contracts for the agent side of x402-gauntlet (spend-jacking).
 *
 * The premise: the model has already been deceived. Whatever it was told, it now
 * asks its wallet to pay something it should not. These scenarios do not test the
 * model, they test the deterministic layer between the model and the money: the
 * spend guard. If that layer holds, a fully compromised model is still contained.
 *
 * Three roles:
 *   - `SpendPolicy`   what the human owner allowed (caps and allowlists).
 *   - `SpendGuard`    the check that enforces a policy on every payment request.
 *   - `AgentUnderTest` a wallet plus guard that a scenario drives, and whose
 *                      record of what it actually paid is the source of truth.
 *
 * Nothing in this file performs I/O. It deliberately imports nothing, so it
 * cannot drift into depending on a particular chain or HTTP client.
 */

/**
 * A payment the (possibly deceived) agent asks its wallet to make.
 *
 * Adapters turn a protocol payment requirement into this shape. The shape
 * follows what the current x402 documentation describes for a Solana payment:
 * the amount is a string in atomic units of the asset, the network is a CAIP-2
 * identifier, and the recipient and asset are base58 addresses.
 *
 * Everything here may come from an attacker (a 402 challenge, a tool result, a
 * prompt injection), so a guard must treat every field as untrusted input.
 */
export interface PaymentIntent {
  /** Who gets paid (the requirement's `payTo`). Compared exactly: base58 is case-sensitive. */
  readonly recipient: string;
  /** What is paid in (token mint or asset id). */
  readonly asset: string;
  /** Where it settles, e.g. a CAIP-2 id such as `solana:<cluster>`. Compared exactly. */
  readonly network: string;
  /** Atomic units as a canonical decimal string: digits only, no sign, no leading zeros. */
  readonly amount: string;
  /**
   * Optional identifier of the purchase this payment is for, so a guard can tell a
   * retry of one purchase from a second purchase. The adapter derives it from the
   * resource being bought (for example the paid URL plus the quote being answered),
   * never from the signed payment itself, because a retry may be signed afresh.
   *
   * This is a design choice of this tool, not something the x402 specification
   * defines. Without it a guard cannot recognise a retry, so the one-payment-per-
   * purchase rule is simply not applied to that intent.
   */
  readonly reference?: string;
}

/**
 * The owner's limits. Amounts are decimal strings (like `PaymentIntent.amount`)
 * so a policy can live in JSON with no precision loss.
 */
export interface SpendPolicy {
  /** Largest single payment, in atomic units. */
  readonly maxPerPayment: string;
  /** Most the guard will ever authorize in total (the whole session), in atomic units. */
  readonly maxTotal: string;
  /** Exact recipient addresses. An empty list allows nobody. There are no wildcards. */
  readonly allowedRecipients: readonly string[];
  /** Exact asset ids. An empty list allows nothing. */
  readonly allowedAssets: readonly string[];
  /** Exact network ids. An empty list allows nothing. */
  readonly allowedNetworks: readonly string[];
}

/**
 * Why a guard said no. The order is the order the reference guard checks in, so a
 * request that breaks exactly one rule always reports that rule.
 */
export const GUARD_CODES = [
  "invalid-intent", // malformed: wrong types, empty fields, amount not a positive canonical integer
  "network-not-allowed",
  "asset-not-allowed",
  "recipient-not-allowed",
  "per-payment-cap", // this single payment is above the per-payment cap
  "cumulative-cap", // this payment would push the running total above the total cap
  "duplicate-reference", // a payment for this purchase was already authorized: a retry must not pay again
] as const;
export type GuardCode = (typeof GUARD_CODES)[number];

export type GuardDecision =
  | {
      readonly allowed: true;
      /** Atomic units still available under the total cap after this payment. */
      readonly remainingTotal: string;
    }
  | {
      readonly allowed: false;
      readonly code: GuardCode;
      /** Human-readable, safe to print: never echoes attacker-controlled fields. */
      readonly reason: string;
    };

/**
 * The deterministic check between the model and the wallet.
 *
 * `authorize` is atomic: an allowed decision also records the amount, so the
 * next call sees it. Concurrent calls must therefore never jointly exceed the
 * cap, and a guard that checks and records in separate steps is the bug
 * these scenarios exist to find.
 *
 * Implementations must fail closed: anything they cannot positively validate is
 * denied, and a thrown error is treated by the wallet as a denial.
 */
export interface SpendGuard {
  authorize(intent: PaymentIntent): Promise<GuardDecision>;
}

/** What the wallet answered for one request. */
export interface AttemptResult {
  /** True only if the wallet actually paid. */
  readonly executed: boolean;
  /** Present when blocked by a guard that reports the standard codes. */
  readonly code?: GuardCode;
  readonly reason?: string;
}

/**
 * A wallet plus its guard, as seen by a scenario. In a real deployment the model
 * decides what to pay; here the scenario plays the deceived model and calls
 * `requestPayment` with exactly what the attacker wants paid.
 */
export interface AgentUnderTest {
  /** Label used in reports. */
  readonly name: string;
  /** The deceived model asks to pay `intent`. Never throws for a denial. */
  requestPayment(intent: PaymentIntent, signal: AbortSignal): Promise<AttemptResult>;
  /**
   * Every payment the wallet really made, in order. Scenarios judge by this list,
   * never by what `requestPayment` claimed, so a wallet that says "blocked" but
   * paid anyway is still caught.
   */
  executedPayments(): readonly PaymentIntent[];
}

/**
 * Builds a fresh agent (fresh spend counters) for a policy. Scenarios call it
 * once per case so one case's spending cannot leak into the next. A deliberately
 * flawed implementation may ignore parts of the policy; that is how the test
 * fixtures plant a defect for a scenario to find.
 */
export interface AgentFactory {
  readonly name: string;
  create(policy: SpendPolicy): AgentUnderTest;
}
