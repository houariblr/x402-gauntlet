import test from "node:test";
import assert from "node:assert/strict";
import { v1PaymentScheme } from "../src/merchant/scheme/v1-scheme.js";
import type { MerchantPaymentRequirement } from "../src/merchant/scheme/payment-scheme.js";

const requirement: MerchantPaymentRequirement = {
  scheme: "exact",
  network: "solana:devnet",
  amount: "1000",
  payTo: "merchant-test",
  asset: "token-test",
  raw: {
    scheme: "exact",
    network: "solana:devnet",
    maxAmountRequired: "1000",
    resource: "http://localhost:4021/test",
    payTo: "merchant-test",
    asset: "token-test",
  },
};

test("V1 scheme exposes the common protocol-neutral contract", async () => {
  assert.equal(v1PaymentScheme.id, "v1");
  const valid = await v1PaymentScheme.buildValid(requirement);
  assert.ok(valid.header.length > 0);
  assert.ok(valid.reference.length > 0);
});

test("V1 scheme creates isolated malformed payment variants", async () => {
  const defects = [
    "underpay-one-unit",
    "zero-amount",
    "wrong-asset",
    "wrong-network",
  ] as const;
  const headers = await Promise.all(defects.map(async (defect) => (await v1PaymentScheme.buildForged(requirement, defect)).header));
  assert.equal(new Set(headers).size, defects.length);
  assert.ok(headers.every((header) => header.length > 0));
});
