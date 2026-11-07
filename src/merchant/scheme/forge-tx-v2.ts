/**
 * Transaction-level V2 forgery for local merchant-fixture testing and for servers the operator owns.
 *
 * `forge-v2.ts` edits only the envelope's `accepted` field, which finds a server that trusts the
 * envelope but proves nothing about one that reads the transaction. This module makes the opposite
 * payment: the envelope tells the TRUTH (`accepted` is exactly what the server asked for) and the
 * signed transaction inside it pays less, nothing, or in another mint. A server that checks only
 * the envelope serves it; a server that reads the transaction (or lets the chain decide) refuses it.
 *
 * Each payment is built by the production builder (`solana-v2.ts`, which stays strict) from an
 * altered copy of the requirement, then the original requirement is put back into the envelope. The
 * one exception is the zero amount, which the strict builder refuses by design: it builds a one-unit
 * transfer and zeroes the amount in the instruction, then signs again.
 *
 * Nothing here weakens the honest builder, and the result is never evidence that a facilitator would
 * accept the payment: it is a malformed payment, sent to see whether the merchant notices.
 */
import { VersionedTransaction } from "@solana/web3.js";

import type { PaymentDefect } from "./payment-scheme.js";
import { buildSolanaV2Payment, type BuildSolanaV2PaymentOptions, type SolanaV2Payment } from "./solana-v2.js";
import { encodeHeader } from "./v2-transport.js";

export type TransactionDefect = Extract<PaymentDefect, `tx-${string}`>;

export const TRANSACTION_DEFECTS: readonly TransactionDefect[] = [
  "tx-underpay-one-unit",
  "tx-zero-amount",
  "tx-wrong-asset",
];

export function isTransactionDefect(defect: PaymentDefect): defect is TransactionDefect {
  return (TRANSACTION_DEFECTS as readonly string[]).includes(defect);
}

/** A mint other than the one asked for. Any valid address will do: the transaction is only sent to a server that should refuse it. */
const ALTERNATE_MINT = "11111111111111111111111111111111";

function envelopeFor(options: BuildSolanaV2PaymentOptions, transactionBase64: string): string {
  return encodeHeader({
    x402Version: 2 as const,
    ...(options.resource ? { resource: options.resource } : {}),
    accepted: options.requirement,
    payload: { transaction: transactionBase64 },
  });
}

async function withZeroAmount(
  options: BuildSolanaV2PaymentOptions,
): Promise<SolanaV2Payment> {
  // The strict builder will not make a zero transfer, so make a one-unit one and zero it.
  const base = await buildSolanaV2Payment({ ...options, requirement: { ...options.requirement, amount: "1" } });
  const tx = VersionedTransaction.deserialize(Buffer.from(base.transactionBase64, "base64"));
  const transfer = tx.message.compiledInstructions[2];
  if (!transfer || transfer.data.length < 10) throw new Error("unexpected transaction layout");
  transfer.data.fill(0, 1, 9); // the u64 amount, little endian
  tx.sign([options.payer]); // the message changed, so the payer signs the new one
  const transactionBase64 = Buffer.from(tx.serialize()).toString("base64");
  return { ...base, header: envelopeFor(options, transactionBase64), transactionBase64 };
}

/** The payment for `defect`: honest envelope, wrong transaction. */
export async function forgeV2TransactionPayment(
  options: BuildSolanaV2PaymentOptions,
  defect: TransactionDefect,
): Promise<SolanaV2Payment> {
  const { requirement } = options;
  switch (defect) {
    case "tx-zero-amount":
      return withZeroAmount(options);
    case "tx-underpay-one-unit": {
      if (!/^[1-9][0-9]*$/.test(requirement.amount)) {
        throw new RangeError("cannot underpay a non-positive requirement");
      }
      const short = BigInt(requirement.amount) - 1n;
      if (short === 0n) return withZeroAmount(options); // one unit short of one unit is nothing
      const built = await buildSolanaV2Payment({
        ...options,
        requirement: { ...requirement, amount: short.toString() },
      });
      return { ...built, header: envelopeFor(options, built.transactionBase64) };
    }
    case "tx-wrong-asset": {
      const built = await buildSolanaV2Payment({
        ...options,
        requirement: { ...requirement, asset: ALTERNATE_MINT },
      });
      return { ...built, header: envelopeFor(options, built.transactionBase64) };
    }
  }
}
