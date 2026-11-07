/**
 * x402 V2 / Solana Exact adapter for the protocol-neutral merchant attack API.
 *
 * The adapter deliberately receives its signer and blockhash provider from the
 * caller. It never reads key files, environment variables, or contacts an RPC
 * endpoint on its own. This keeps credential handling outside the attack layer.
 */
import { createHash } from "node:crypto";
import type { Signer, PublicKey } from "@solana/web3.js";
import type { Target } from "../../core/types.js";
import {
  fetchChallengeV2,
  sendPaymentV2,
  type PaymentRequirementV2,
  type ResourceDescriptor,
} from "./v2-transport.js";
import { forgeV2PaymentHeader, reencodeV2PaymentHeader } from "./forge-v2.js";
import { forgeV2TransactionPayment, isTransactionDefect } from "./forge-tx-v2.js";
import {
  buildSolanaV2Payment,
  type BlockhashProvider,
  type SolanaV2Payment,
} from "./solana-v2.js";
import type {
  BuiltMerchantPayment,
  MerchantChallenge,
  MerchantPaymentReply,
  MerchantPaymentRequirement,
  PaymentDefect,
  PaymentScheme,
} from "./payment-scheme.js";

export interface V2PaymentSchemeOptions {
  readonly payer: Signer;
  readonly getBlockhash: BlockhashProvider;
  readonly decimals: number;
  readonly tokenProgramId?: PublicKey;
  readonly resource?: ResourceDescriptor;
  /**
   * Compute unit limit for each payment built. Two payments from the same payer, requirement and
   * blockhash are otherwise byte-identical, and a server would see the second as a replay. A real
   * cluster hands out the same blockhash for a while, so live runs vary this value per payment.
   * Without it the builder's default applies.
   */
  readonly computeUnitLimit?: () => number;
  /**
   * Overrides how forged payments are made. Without it, `buildForged` builds a valid payment and
   * edits only the envelope's `accepted` requirement (`forge-v2.ts`). Forgery stays out of
   * `solana-v2.ts` on purpose, so the production-valid builder is never weakened to make
   * malformed payments.
   */
  readonly buildForged?: (
    requirement: PaymentRequirementV2,
    defect: PaymentDefect,
  ) => Promise<SolanaV2Payment>;
}

function asV2Requirement(value: MerchantPaymentRequirement): PaymentRequirementV2 {
  const raw = value.raw as Partial<PaymentRequirementV2> | null;
  if (
    !raw ||
    raw.scheme !== value.scheme ||
    raw.network !== value.network ||
    raw.amount !== value.amount ||
    raw.payTo !== value.payTo ||
    raw.asset !== value.asset
  ) {
    throw new TypeError("V2 requirement is missing or does not match its normalized fields");
  }
  return raw as PaymentRequirementV2;
}

export function normalizeRequirement(raw: PaymentRequirementV2): MerchantPaymentRequirement {
  return {
    scheme: raw.scheme,
    network: raw.network,
    amount: raw.amount,
    payTo: raw.payTo,
    asset: raw.asset,
    raw,
  };
}

function fromBuilt(payment: SolanaV2Payment): BuiltMerchantPayment {
  // A one-way digest is sufficient to correlate local diagnostics without
  // exposing the full serialized transaction in the report.
  const reference = createHash("sha256").update(payment.transactionBase64).digest("hex");
  return { header: payment.header, reference };
}

export function createV2PaymentScheme(options: V2PaymentSchemeOptions): PaymentScheme {
  const buildOptions = (requirement: MerchantPaymentRequirement) => ({
    requirement: asV2Requirement(requirement),
    ...(options.resource ? { resource: options.resource } : {}),
    payer: options.payer,
    getBlockhash: options.getBlockhash,
    decimals: options.decimals,
    ...(options.tokenProgramId ? { tokenProgramId: options.tokenProgramId } : {}),
    ...(options.computeUnitLimit ? { computeUnitLimit: options.computeUnitLimit() } : {}),
  });
  const buildValidPayment = (requirement: MerchantPaymentRequirement): Promise<SolanaV2Payment> =>
    buildSolanaV2Payment(buildOptions(requirement));

  return {
    id: "v2",
    async fetchChallenge(target: Target, signal: AbortSignal): Promise<MerchantChallenge> {
      const challenge = await fetchChallengeV2(target, signal);
      return {
        status: challenge.status,
        body: challenge.raw,
        ...(challenge.requirement
          ? { requirement: normalizeRequirement(challenge.requirement) }
          : {}),
      };
    },
    async buildValid(requirement): Promise<BuiltMerchantPayment> {
      return fromBuilt(await buildValidPayment(requirement));
    },
    async buildForged(requirement, defect): Promise<BuiltMerchantPayment> {
      if (options.buildForged) {
        return fromBuilt(await options.buildForged(asV2Requirement(requirement), defect));
      }
      if (isTransactionDefect(defect)) {
        return fromBuilt(await forgeV2TransactionPayment(buildOptions(requirement), defect));
      }
      const valid = await buildValidPayment(requirement);
      const header = forgeV2PaymentHeader(valid.header, defect);
      // Reference the forged header itself: the transaction inside is the valid one, unchanged.
      return { header, reference: createHash("sha256").update(header).digest("hex") };
    },
    reencode: (paymentHeader) => reencodeV2PaymentHeader(paymentHeader),
    // A custom forge builder can only be trusted with what it was written for: the envelope defects.
    supportsDefect: (defect) => !options.buildForged || !isTransactionDefect(defect),
    defectScope: (defect) => (isTransactionDefect(defect) ? "transaction" : "envelope"),
    async send(target, paymentHeader, signal): Promise<MerchantPaymentReply> {
      const reply = await sendPaymentV2(target, paymentHeader, signal);
      return {
        status: reply.status,
        body: reply.body,
        ...(reply.settlement ? { settled: reply.settlement.success } : {}),
        ...(reply.settlement?.errorReason
          ? { settlementError: reply.settlement.errorReason }
          : {}),
        ...(reply.requiredError ? { requiredError: reply.requiredError } : {}),
      };
    },
  };
}
