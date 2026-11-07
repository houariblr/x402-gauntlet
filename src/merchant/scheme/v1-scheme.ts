/** V1 adapter. Keeps the existing mock-HMAC client as the source of truth. */
import type { Target } from "../../core/types.js";
import {
  buildPayment,
  fetchChallenge,
  sendPayment,
  type PaymentRequirement,
} from "../client.js";
import type {
  BuiltMerchantPayment,
  MerchantChallenge,
  MerchantPaymentReply,
  MerchantPaymentRequirement,
  PaymentDefect,
  PaymentScheme,
} from "./payment-scheme.js";

function asV1Requirement(value: MerchantPaymentRequirement): PaymentRequirement {
  return value.raw as PaymentRequirement;
}

function normalizeChallenge(value: Awaited<ReturnType<typeof fetchChallenge>>): MerchantChallenge {
  const req = value.requirement;
  return {
    status: value.status,
    body: value.body,
    ...(req
      ? {
          requirement: {
            scheme: req.scheme,
            network: req.network,
            amount: req.maxAmountRequired,
            payTo: req.payTo,
            asset: req.asset,
            raw: req,
          },
        }
      : {}),
  };
}

function built(header: string, reference: string): BuiltMerchantPayment {
  return { header, reference };
}

export const v1PaymentScheme: PaymentScheme = {
  id: "v1",
  async fetchChallenge(target: Target, signal: AbortSignal) {
    return normalizeChallenge(await fetchChallenge(target, signal));
  },
  async buildValid(requirement) {
    const payment = buildPayment(asV1Requirement(requirement));
    return built(payment.header, payment.envelope.payload.nonce);
  },
  async buildForged(requirement, defect: PaymentDefect) {
    const raw = asV1Requirement(requirement);
    let forged: ReturnType<typeof buildPayment>;
    switch (defect) {
      case "underpay-one-unit":
        forged = buildPayment(raw, { amount: (BigInt(raw.maxAmountRequired) - 1n).toString() });
        break;
      case "zero-amount":
        forged = buildPayment(raw, { amount: "0" });
        break;
      case "wrong-asset":
        forged = buildPayment({ ...raw, asset: "gauntlet-fake-asset" });
        break;
      case "wrong-network":
        forged = buildPayment({
          ...raw,
          network: raw.network === "gauntlet-fake-net" ? "other" : "gauntlet-fake-net",
        });
        break;
      default:
        throw new Error(`the V1 mock scheme has no transaction to forge (${defect})`);
    }
    return built(forged.header, forged.envelope.payload.nonce);
  },
  async send(target, paymentHeader, signal): Promise<MerchantPaymentReply> {
    const reply = await sendPayment(target, paymentHeader, signal);
    return {
      status: reply.status,
      body: reply.body,
      // V1 mock fixture has no standardized settlement response header.
    };
  },
};
