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
    default:
      throw new TypeError(`${defect} is a transaction defect; see forge-tx-v2.ts`);
  }
  return encodeHeader({ ...envelope, accepted: forged });
}

export interface ReencodedHeader {
  readonly name: string;
  readonly header: string;
}

/**
 * The same signed transaction in differently spelled envelopes. Each variant means exactly what the
 * original means to a server that reads the transaction, and differs from it byte for byte to a server
 * that remembers headers. A server that serves one of them after serving the original has recognised
 * the payment by its header, not by its transaction.
 */
export function reencodeV2PaymentHeader(header: string): ReencodedHeader[] {
  const envelope = decodeHeader<V2Envelope>(header);
  if (
    envelope.x402Version !== 2 ||
    !envelope.accepted ||
    typeof envelope.payload?.transaction !== "string"
  ) {
    throw new TypeError("not a supported x402 V2 payment envelope");
  }
  const entries = Object.entries(envelope);
  const resource = (envelope.resource ?? {}) as Record<string, unknown>;
  const variants: ReencodedHeader[] = [
    {
      name: "reordered-keys-extra-field",
      header: encodeHeader({ ...Object.fromEntries([...entries].reverse()), "x-gauntlet": "reencoded" }),
    },
    {
      name: "changed-resource-description",
      header: encodeHeader({ ...envelope, resource: { ...resource, description: "re-encoded by gauntlet" } }),
    },
    {
      name: "pretty-printed-json",
      header: Buffer.from(JSON.stringify(envelope, null, 2), "utf8").toString("base64"),
    },
    {
      name: "base64url-unpadded",
      header: header.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
    },
  ];
  // A variant identical to the original would be a plain replay, not a re-encoding.
  return variants.filter((v) => v.header !== header);
}
