import test from "node:test";
import { request as httpRequest } from "node:http";
import assert from "node:assert/strict";
import { Keypair } from "@solana/web3.js";
import { buildSolanaV2Payment } from "../src/merchant/scheme/solana-v2.js";
import { forgeV2PaymentHeader } from "../src/merchant/scheme/forge-v2.js";
import { decodeHeader, encodeHeader, PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER, type PaymentRequirementV2 } from "../src/merchant/scheme/v2-transport.js";
import { startV2Fixture, V2_FIXTURE_REQUIREMENT, type V2FixtureFlaw } from "../fixtures/vulnerable-server-v2/server.js";

// The fixture reads the transaction, so the payment sent to it must be a real one.
const REAL_HEADER = (
  await buildSolanaV2Payment({
    requirement: V2_FIXTURE_REQUIREMENT,
    payer: Keypair.generate(),
    decimals: 6,
    getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
  })
).header;

/** A real payment for the fixture's own requirement; for any other requirement an envelope that is only ever forged, never sent. */
function validHeader(requirement: PaymentRequirementV2 = V2_FIXTURE_REQUIREMENT): string {
  if (requirement === V2_FIXTURE_REQUIREMENT) return REAL_HEADER;
  return encodeHeader({
    x402Version: 2,
    accepted: requirement,
    payload: { transaction: Buffer.from("local-only-transaction").toString("base64") },
  });
}

async function send(baseUrl: string, header: string, path = "/resource") {
  return fetch(new URL(path, baseUrl), { headers: { [PAYMENT_SIGNATURE_HEADER]: header } });
}

// Use independent TCP connections so Promise.all represents concurrent HTTP
// arrivals rather than requests serialized by a shared keep-alive connection.
async function sendOnFreshConnection(baseUrl: string, header: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(new URL("/resource", baseUrl), {
      method: "GET",
      agent: false,
      headers: { [PAYMENT_SIGNATURE_HEADER]: header },
    }, (res) => {
      res.resume();
      res.once("end", () => resolve(res.statusCode ?? 0));
    });
    req.once("error", reject);
    req.end();
  });
}

const forgedCases: readonly { defect: "underpay-one-unit" | "zero-amount" | "wrong-asset" | "wrong-network"; flaw: V2FixtureFlaw }[] = [
  { defect: "underpay-one-unit", flaw: "underpay" },
  { defect: "zero-amount", flaw: "underpay" },
  { defect: "wrong-asset", flaw: "asset" },
  { defect: "wrong-network", flaw: "network" },
];

test("forgeV2PaymentHeader changes only the accepted requirement", () => {
  const original = validHeader();
  const before = decodeHeader<{ accepted: PaymentRequirementV2; payload: { transaction: string } }>(original);
  const forged = decodeHeader<{ accepted: PaymentRequirementV2; payload: { transaction: string } }>(
    forgeV2PaymentHeader(original, "underpay-one-unit"),
  );
  assert.equal(forged.accepted.amount, "999");
  assert.equal(forged.payload.transaction, before.payload.transaction);
  assert.equal(before.accepted.amount, "1000");
});

test("forgeV2PaymentHeader rejects malformed envelopes and impossible underpayment", () => {
  assert.throws(() => forgeV2PaymentHeader("not-base64-json", "wrong-network"));
  const zero = validHeader({ ...V2_FIXTURE_REQUIREMENT, amount: "0" });
  assert.throws(() => forgeV2PaymentHeader(zero, "underpay-one-unit"), /non-positive/);
});

test("V2 fixture returns a V2 challenge and settles a well-formed local payment", async (t) => {
  const fixture = await startV2Fixture();
  t.after(() => fixture.close());
  const challenge = await fetch(new URL("/resource", fixture.baseUrl));
  assert.equal(challenge.status, 402);
  const required = challenge.headers.get("payment-required");
  assert.ok(required);
  const decoded = decodeHeader<{ accepts: PaymentRequirementV2[] }>(required);
  assert.deepEqual(decoded.accepts[0], V2_FIXTURE_REQUIREMENT);

  const reply = await send(fixture.baseUrl, validHeader());
  assert.equal(reply.status, 200);
  const settlement = reply.headers.get(PAYMENT_RESPONSE_HEADER);
  assert.ok(settlement);
  assert.equal(decodeHeader<{ success: boolean }>(settlement).success, true);
  assert.equal(fixture.events.length, 1);
  assert.equal(fixture.events[0]?.served, true);
});

test("V2 fixture rejects each forged requirement unless its matching flaw is enabled", async (t) => {
  for (const item of forgedCases) {
    const fixture = await startV2Fixture();
    try {
      const forged = forgeV2PaymentHeader(validHeader(), item.defect);
      const reply = await send(fixture.baseUrl, forged);
      assert.equal(reply.status, 402, `${item.defect} should be rejected by the fixed fixture`);
    } finally {
      await fixture.close();
    }

    const vulnerable = await startV2Fixture({ flaws: [item.flaw] });
    try {
      const forged = forgeV2PaymentHeader(validHeader(), item.defect);
      const reply = await send(vulnerable.baseUrl, forged);
      assert.equal(reply.status, 200, `${item.defect} should trigger only its matching flaw`);
    } finally {
      await vulnerable.close();
    }
  }
});

test("V2 fixture rejects replay unless replay flaw is enabled", async (t) => {
  const fixed = await startV2Fixture();
  try {
    const header = validHeader();
    assert.equal((await send(fixed.baseUrl, header)).status, 200);
    assert.equal((await send(fixed.baseUrl, header)).status, 409);
  } finally {
    await fixed.close();
  }

  const vulnerable = await startV2Fixture({ flaws: ["replay"] });
  try {
    const header = validHeader();
    assert.equal((await send(vulnerable.baseUrl, header)).status, 200);
    assert.equal((await send(vulnerable.baseUrl, header)).status, 200);
  } finally {
    await vulnerable.close();
  }
});

test("V2 fixture exposes the check-record race only when race flaw is enabled", async (t) => {
  for (const [flaws, race] of [[[], false], [["race"], true]] as const) {
    const fixture = await startV2Fixture({ flaws });
    try {
      const header = validHeader();
      const statuses = await Promise.all(Array.from({ length: 10 }, () => sendOnFreshConnection(fixture.baseUrl, header)));
      const served = statuses.filter((status) => status === 200).length;
      // Fixed server: exactly one. Racy server: more than one (how many depends on arrival timing).
      if (race) assert.ok(served > 1, `expected a double serve, got ${served}`);
      else assert.equal(served, 1);
    } finally {
      await fixture.close();
    }
  }
});

test("serve-before-settle serves only when the dedicated flaw is enabled", async (t) => {
  for (const [flaws, expectedStatus] of [[[], 402], [["serve-before-settle"], 200]] as const) {
    const fixture = await startV2Fixture({ flaws });
    try {
      const reply = await send(fixture.baseUrl, validHeader(), "/resource?settlement=fail");
      assert.equal(reply.status, expectedStatus);
      const header = reply.headers.get(PAYMENT_RESPONSE_HEADER);
      assert.ok(header);
      assert.equal(decodeHeader<{ success: boolean }>(header).success, false);
      assert.equal(fixture.events[0]?.settled, false);
      assert.equal(fixture.events[0]?.served, expectedStatus === 200);
    } finally {
      await fixture.close();
    }
  }
});
