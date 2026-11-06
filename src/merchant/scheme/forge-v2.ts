/**
 * Header-level V2 mutation adapter for local merchant-fixture testing.
 *
 * This deliberately mutates the x402 envelope's `accepted` requirement while
 * leaving the serialized transaction untouched. It is useful for testing a
 * merchant that trusts the envelope instead of binding it to the transaction.
 * It does NOT create a chain-valid underpayment transaction and must never be
 * presented as proof that a facilitator would accept the payment.
 */
import { decodeHeader, encodeHeader, type PaymentRequirementV2 } from "./v2-transport.js";
import type { PaymentDefect } from "./payment-scheme.js";

interface V2Envelope {
  readonly x402Version: 2;
  readonly resource?: unknown;
  readonly accepted: PaymentRequirementV2;
  readonly payload: { readonly transaction: string };
  readonly [key: string]: unknown;
}

const ALTERNATE_ASSET = "11111111111111111111111111111111";

export function forgeV2PaymentHeader(header: string, defect: PaymentDefect): string {
  const envelope = decodeHeader<V2Envelope>(header);
  if (
    envelope.x402Version !== 2 ||
    !envelope.accepted ||
    typeof envelope.payload?.transaction !== "string"
  ) {
    throw new TypeError("not a supported x402 V2 payment envelope");
  }

  const accepted = envelope.accepted;
  let forged: PaymentRequirementV2;
  switch (defect) {
    case "underpay-one-unit": {
      if (!/^[1-9][0-9]*$/.test(accepted.amount) || BigInt(accepted.amount) < 1n) {
        throw new RangeError("cannot underpay a non-positive requirement");
      }
      forged = { ...accepted, amount: (BigInt(accepted.amount) - 1n).toString() };
      break;
    }
    case "zero-amount":
      forged = { ...accepted, amount: "0" };
      break;
    case "wrong-asset":
      forged = { ...accepted, asset: ALTERNATE_ASSET };
      break;
    case "wrong-network":
      forged = {
        ...accepted,
        network: accepted.network === "solana:mainnet" ? "solana:devnet" : "solana:mainnet",
      };
      break;
  }
  return encodeHeader({ ...envelope, accepted: forged });
}
