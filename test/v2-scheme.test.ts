import test from "node:test";
import assert from "node:assert/strict";
import { Keypair } from "@solana/web3.js";
import { decodeHeader } from "../src/merchant/scheme/v2-transport.js";
import { createV2PaymentScheme } from "../src/merchant/scheme/v2-scheme.js";
import type { MerchantPaymentRequirement } from "../src/merchant/scheme/payment-scheme.js";

const payer = Keypair.generate();
const mint = Keypair.generate().publicKey.toBase58();
const payTo = Keypair.generate().publicKey.toBase58();
const blockhash = Keypair.generate().publicKey.toBase58();
const requirement: MerchantPaymentRequirement = {
  scheme: "exact",
  network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  amount: "1000",
  payTo,
  asset: mint,
  raw: {
    scheme: "exact",
    network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    amount: "1000",
    payTo,
    asset: mint,
  },
};

const scheme = createV2PaymentScheme({
  payer,
  decimals: 6,
  getBlockhash: async () => ({ blockhash, lastValidBlockHeight: 100 }),
});

test("V2 scheme builds a valid Solana Exact PaymentPayload without an RPC dependency", async () => {
  assert.equal(scheme.id, "v2");
  const built = await scheme.buildValid(requirement);
  assert.ok(built.header.length > 0);
  assert.match(built.reference, /^[a-f0-9]{64}$/);

  const envelope = decodeHeader<{
    x402Version: number;
    accepted: { scheme: string; network: string; amount: string };
    payload: { transaction: string };
  }>(built.header);
  assert.equal(envelope.x402Version, 2);
  assert.equal(envelope.accepted.scheme, "exact");
  assert.equal(envelope.accepted.network, requirement.network);
  assert.equal(envelope.accepted.amount, requirement.amount);
  assert.ok(Buffer.from(envelope.payload.transaction, "base64").length > 0);
});

test("V2 scheme refuses forged payments until the isolated forge adapter is supplied", async () => {
  await assert.rejects(
    () => scheme.buildForged(requirement, "underpay-one-unit"),
    /forged-payment builder is not configured/,
  );
});
