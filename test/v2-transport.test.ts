import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  encodeHeader,
  parseChallenge,
  parseSettlement,
  PAYMENT_REQUIRED_HEADER,
  type PaymentRequirementV2,
} from "../src/merchant/scheme/v2-transport.js";

const req: PaymentRequirementV2 = {
  scheme: "exact",
  network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  amount: "2500000",
  payTo: "2wKupLR9q6wXYppw8Gr2NvWxKBUqm4PPJKkQfoxHEBg4",
  asset: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
  extra: { feePayer: "2wKupLR9q6wXYppw8Gr2NvWxKBUqm4PPJKkQfoxHDBg4" },
};

describe("parseChallenge", () => {
  it("parses the spec's singular `accepted` shape", () => {
    const header = encodeHeader({ x402Version: 2, accepted: req, resource: { url: "https://x" } });
    const c = parseChallenge(402, header, {});
    assert.deepEqual(c.requirement, req);
    assert.equal(c.resource?.url, "https://x");
  });

  it("parses a real server's `accepts` array shape (same framing as V1)", () => {
    const header = encodeHeader({ x402Version: 2, accepts: [req] });
    const c = parseChallenge(402, header, {});
    assert.deepEqual(c.requirement, req);
  });

  it("is undefined, not throwing, when the header is missing", () => {
    const c = parseChallenge(402, null, { some: "body" });
    assert.equal(c.requirement, undefined);
    assert.deepEqual(c.raw, { some: "body" });
  });

  it("is undefined when the header is present but not valid base64 JSON", () => {
    const c = parseChallenge(402, "not-base64-json!!", {});
    assert.equal(c.requirement, undefined);
  });

  it("is undefined when status is not 402 even with a header present", () => {
    const header = encodeHeader({ x402Version: 2, accepted: req });
    const c = parseChallenge(200, header, {});
    assert.equal(c.requirement, undefined);
  });

  it("is undefined when the requirement is missing required fields", () => {
    const header = encodeHeader({ x402Version: 2, accepted: { scheme: "exact" } });
    const c = parseChallenge(402, header, {});
    assert.equal(c.requirement, undefined);
  });
});

describe("parseSettlement", () => {
  it("decodes a PAYMENT-RESPONSE header", () => {
    const header = encodeHeader({ success: false, errorReason: "insufficient_funds" });
    assert.deepEqual(parseSettlement(header), { success: false, errorReason: "insufficient_funds" });
  });

  it("is undefined when absent or malformed", () => {
    assert.equal(parseSettlement(null), undefined);
    assert.equal(parseSettlement("garbage"), undefined);
    assert.equal(parseSettlement(encodeHeader({ no: "success field" })), undefined);
  });
});

describe("PAYMENT_REQUIRED_HEADER constant", () => {
  it("is lowercase, matching how fetch's Headers normalizes names", () => {
    assert.equal(PAYMENT_REQUIRED_HEADER, "payment-required");
  });
});
