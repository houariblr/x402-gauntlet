/**
 * Builds and partially signs a Solana SPL-token transfer for the x402 V2
 * "exact" scheme, from a `PaymentRequirementV2`.
 *
 * What this follows, and where it comes from (read on 2026-11-06):
 *   - A mirror of the "Exact Scheme - SVM" specification (x402repo.vercel.app);
 *     the coinbase/x402 original could not be fetched from this environment.
 *   - The verification code of one open-source facilitator (r402-svm, Rust).
 *   - solana.com's x402 page, which names the three V2 headers but does not
 *     document the payload.
 *
 * Rules taken from those sources:
 *   1. Payload: `{ payload: { transaction: "<base64>" } }`, a serialized,
 *      partially signed versioned transaction. `accepted` must equal the
 *      requirement the server sent.
 *   2. Exactly three instructions, in this order: compute-unit limit, compute-unit
 *      price, then `TransferChecked` (SPL Token or Token-2022). A plain `Transfer`
 *      is rejected.
 *   3. `extra.feePayer` pays the fee. The client signs as the token authority and
 *      leaves the fee payer's signature empty; the facilitator adds it. The fee
 *      payer must not be the transfer authority and must not appear in any
 *      instruction's accounts.
 *   4. The destination associated token account must already exist unless a
 *      create-ATA instruction is present, and that facilitator refuses create-ATA.
 *      This builder never adds one.
 *   5. The amount must equal the requirement's amount exactly.
 *
 * Verified live, once (2026-11-06, Solana devnet, `scripts/solana-v2-smoke.ts`):
 *   a payment of 1000 atomic units of the devnet USDC mint, built by this module, was
 *   accepted by the facilitator behind the test seller (`success: true`) and finalized
 *   on chain. The block explorer showed a version-0 transaction of 429 bytes, the
 *   facilitator's account as fee payer (the payer's SOL balance did not change), and
 *   405 compute units used of the 20,000 limit set here. That covers the payload shape,
 *   the partial signature with a separate fee payer, and an existing destination
 *   account, for that one facilitator and that one SPL Token mint.
 *
 * Still NOT verified:
 *   - Any other facilitator, or Token-2022. One success is not a compatibility claim.
 *   - The compute-unit limit and price below beyond that one facilitator. The sources
 *     say a facilitator caps both but not what the caps are; the defaults are this
 *     tool's own choice.
 *   - Whether every facilitator accepts a version-0 message. The one read
 *     deserializes a `VersionedTransaction`.
 *   - Behaviour when `extra.feePayer` is absent. The facilitator read requires it.
 *     This builder then falls back to the payer paying its own fee, which suits a
 *     self-facilitating test server but is refused by a facilitator, because the
 *     fee payer would be the transfer authority.
 */

import {
  ComputeBudgetProgram,
  PublicKey,
  TransactionMessage,
  VersionedTransaction,
  type Signer,
  type TransactionInstruction,
} from "@solana/web3.js";
import {
  TOKEN_PROGRAM_ID,
  createTransferCheckedInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";

import { encodeHeader, type PaymentRequirementV2, type ResourceDescriptor } from "./v2-transport.js";

/** This tool's defaults: a token transfer needs far less than this, and both stay low. */
export const DEFAULT_COMPUTE_UNIT_LIMIT = 20_000;
export const DEFAULT_COMPUTE_UNIT_PRICE_MICROLAMPORTS = 1;

/** Injected rather than fetched here, so the builder is testable with no RPC call. */
export interface BlockhashProvider {
  (): Promise<{ blockhash: string; lastValidBlockHeight: number }>;
}

export interface BuildSolanaV2PaymentOptions {
  readonly requirement: PaymentRequirementV2;
  readonly resource?: ResourceDescriptor;
  readonly payer: Signer;
  readonly getBlockhash: BlockhashProvider;
  /**
   * Decimals of the mint, as `TransferChecked` carries them. The requirement does not say, so the
   * caller reads them from the mint account (the smoke script does).
   */
  readonly decimals: number;
  /** SPL Token (default) or Token-2022. It also decides the destination account's address. */
  readonly tokenProgramId?: PublicKey;
  readonly computeUnitLimit?: number;
  readonly computeUnitPriceMicroLamports?: number;
}

export interface SolanaV2Payment {
  readonly header: string;
  /** Base64-encoded wire transaction, exposed for logging/debugging. */
  readonly transactionBase64: string;
  readonly feePayer: string;
  /** False when a fee payer other than `payer` still needs to co-sign before submission. */
  readonly fullySigned: boolean;
}

const POSITIVE_INT = /^[1-9][0-9]*$/;
const U64_MAX = (1n << 64n) - 1n;

function feePayerOf(requirement: PaymentRequirementV2, payer: PublicKey): PublicKey {
  const extra = requirement.extra?.feePayer;
  return typeof extra === "string" ? new PublicKey(extra) : payer;
}

function requireIntegerIn(name: string, value: number, min: number, max: number): void {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer from ${min} to ${max}`);
  }
}

/**
 * Builds the three-instruction transfer, signs with `payer`, and encodes the wire transaction as the
 * `PAYMENT-SIGNATURE` header value. Throws rather than build something a facilitator would refuse
 * for a reason this builder can see (bad amount, bad decimals, fee payer inside the instructions).
 */
export async function buildSolanaV2Payment(
  options: BuildSolanaV2PaymentOptions,
): Promise<SolanaV2Payment> {
  const { requirement, payer, getBlockhash } = options;
  const tokenProgramId = options.tokenProgramId ?? TOKEN_PROGRAM_ID;
  const computeUnitLimit = options.computeUnitLimit ?? DEFAULT_COMPUTE_UNIT_LIMIT;
  const computeUnitPrice = options.computeUnitPriceMicroLamports ?? DEFAULT_COMPUTE_UNIT_PRICE_MICROLAMPORTS;

  requireIntegerIn("decimals", options.decimals, 0, 255);
  requireIntegerIn("computeUnitLimit", computeUnitLimit, 1, 1_400_000);
  requireIntegerIn("computeUnitPriceMicroLamports", computeUnitPrice, 0, Number.MAX_SAFE_INTEGER);
  if (!POSITIVE_INT.test(requirement.amount)) {
    throw new RangeError("requirement.amount must be a positive integer string in atomic units");
  }
  const amount = BigInt(requirement.amount);
  if (amount > U64_MAX) throw new RangeError("requirement.amount does not fit in a u64");

  const mint = new PublicKey(requirement.asset);
  const payTo = new PublicKey(requirement.payTo);
  const feePayer = feePayerOf(requirement, payer.publicKey);
  const fullySigned = feePayer.equals(payer.publicKey);

  const sourceAta = getAssociatedTokenAddressSync(mint, payer.publicKey, false, tokenProgramId);
  const destAta = getAssociatedTokenAddressSync(mint, payTo, true, tokenProgramId);

  const instructions: TransactionInstruction[] = [
    ComputeBudgetProgram.setComputeUnitLimit({ units: computeUnitLimit }),
    ComputeBudgetProgram.setComputeUnitPrice({ microLamports: computeUnitPrice }),
    createTransferCheckedInstruction(
      sourceAta,
      mint,
      destAta,
      payer.publicKey,
      amount,
      options.decimals,
      [],
      tokenProgramId,
    ),
  ];

  // The fee payer is a co-signer the facilitator adds, so it must stay out of every instruction.
  if (!fullySigned) {
    for (const ix of instructions) {
      if (ix.keys.some((k) => k.pubkey.equals(feePayer))) {
        throw new Error("the fee payer appears in a transfer instruction's accounts; a facilitator would refuse this");
      }
    }
  }

  const { blockhash } = await getBlockhash();
  const message = new TransactionMessage({
    payerKey: feePayer,
    recentBlockhash: blockhash,
    instructions,
  }).compileToV0Message();
  const tx = new VersionedTransaction(message);
  // Fills only the payer's slot; the fee payer's stays empty for the facilitator.
  tx.sign([payer]);

  const transactionBase64 = Buffer.from(tx.serialize()).toString("base64");

  const envelope = {
    x402Version: 2 as const,
    ...(options.resource ? { resource: options.resource } : {}),
    accepted: requirement,
    payload: { transaction: transactionBase64 },
  };

  return {
    header: encodeHeader(envelope),
    transactionBase64,
    feePayer: feePayer.toBase58(),
    fullySigned,
  };
}
