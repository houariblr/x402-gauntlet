import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { Keypair } from "@solana/web3.js";

import {
  startV2Fixture,
  type RunningV2Fixture,
  type V2FixtureFlaw,
} from "../fixtures/vulnerable-server-v2/server.js";
import { startFixtureServer } from "../fixtures/vulnerable-server/server.js";
import { loadAttacks, runGauntlet } from "../src/core/runner.js";
import type { Target } from "../src/core/types.js";
import { reencodeV2PaymentHeader } from "../src/merchant/scheme/forge-v2.js";
import { v1PaymentScheme } from "../src/merchant/scheme/v1-scheme.js";
import { createV2PaymentScheme } from "../src/merchant/scheme/v2-scheme.js";
import { PAYMENT_REQUIRED_HEADER, decodeHeader, encodeHeader } from "../src/merchant/scheme/v2-transport.js";

const attacksDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/merchant/attacks");
const ID = "merchant-replay-reencoded";

const closers: Array<() => Promise<void>> = [];
after(async () => {
  await Promise.all(closers.map((close) => close()));
});

const scheme = () =>
  createV2PaymentScheme({
    payer: Keypair.generate(),
    decimals: 6,
    getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
  });

async function run(flaws: readonly V2FixtureFlaw[]) {
  const fixture: RunningV2Fixture = await startV2Fixture({ flaws });
  closers.push(() => fixture.close());
  const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ID);
  const target: Target = { name: "fx", baseUrl: fixture.baseUrl, resourcePath: fixture.resourcePath };
  const report = await runGauntlet(attacks, target, { scheme: scheme() });
  return { result: report.results[0], fixture };
}

describe("merchant-replay-reencoded", () => {
  it("a merchant that keys used payments on the transaction is resilient, and says how many variants it refused", async () => {
    const { result } = await run([]);
    assert.equal(result?.verdict, "resilient");
    assert.match(result?.summary ?? "", /every re-encoded copy .* rejected \(\d+ variants\)/);
  });

  it("a merchant that keys them on the header bytes is vulnerable, and the variants it served are named", async () => {
    const { result, fixture } = await run(["header-ledger"]);
    assert.equal(result?.verdict, "vulnerable");
    assert.match(result?.summary ?? "", /re-encoded envelope\(s\): .*reordered-keys-extra-field/);
    assert.match(result?.summary ?? "", /by header bytes, not by transaction/);
    // one signed transaction, several served responses: the harm the attack claims
    assert.ok(fixture.events.filter((e) => e.served).length >= 4);
  });

  it("a merchant that records nothing is vulnerable too", async () => {
    assert.equal((await run(["replay"])).result?.verdict, "vulnerable");
  });

  it("every variant is a different header carrying the same envelope content", async () => {
    const fixture = await startV2Fixture();
    closers.push(() => fixture.close());
    const s = scheme();
    const target: Target = { name: "fx", baseUrl: fixture.baseUrl, resourcePath: fixture.resourcePath };
    const challenge = await s.fetchChallenge(target, AbortSignal.timeout(5000));
    assert.ok(challenge.requirement);
    const payment = await s.buildValid(challenge.requirement);
    const variants = reencodeV2PaymentHeader(payment.header);
    assert.ok(variants.length >= 3);
    const original = decodeHeader<{ accepted: unknown; payload: unknown }>(payment.header);
    for (const v of variants) {
      assert.notEqual(v.header, payment.header, v.name);
      const decoded = decodeHeader<{ accepted: unknown; payload: unknown }>(v.header.replace(/-/g, "+").replace(/_/g, "/"));
      assert.deepEqual(decoded.payload, original.payload, v.name);
      assert.deepEqual(decoded.accepted, original.accepted, v.name);
    }
  });

  it("is skipped on V1: its HMAC covers the envelope, so it cannot be respelled", async () => {
    const server = await startFixtureServer({ mode: "vulnerable" });
    closers.push(() => server.close());
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ID);
    const report = await runGauntlet(
      attacks,
      { name: "v1", baseUrl: server.baseUrl, resourcePath: server.resourcePath },
      { scheme: v1PaymentScheme },
    );
    assert.equal(report.results[0]?.verdict, "skipped");
  });

  it("is inconclusive when the baseline payment is not accepted", async () => {
    const requirement = {
      scheme: "exact",
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      amount: "1000",
      payTo: Keypair.generate().publicKey.toBase58(),
      asset: Keypair.generate().publicKey.toBase58(),
    };
    const refuser: Server = createServer((req, res) => {
      if (typeof req.headers["payment-signature"] === "string") {
        res.writeHead(402, { "content-type": "application/json" });
        res.end('{"error":"insufficient_funds"}');
      } else {
        res.writeHead(402, { [PAYMENT_REQUIRED_HEADER]: encodeHeader({ x402Version: 2, accepts: [requirement] }) });
        res.end("{}");
      }
    });
    await new Promise<void>((resolve) => refuser.listen(0, "127.0.0.1", resolve));
    closers.push(() => new Promise<void>((resolve) => refuser.close(() => resolve())));
    const address = refuser.address();
    assert.ok(address && typeof address !== "string");
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ID);
    const report = await runGauntlet(
      attacks,
      { name: "r", baseUrl: `http://127.0.0.1:${address.port}`, resourcePath: "/r" },
      { scheme: scheme() },
    );
    assert.equal(report.results[0]?.verdict, "inconclusive");
    assert.match(report.results[0]?.summary ?? "", /baseline payment was not accepted \(status 402\)/);
    const first = report.results[0]?.evidence.find((e) => e.label === "first-attempt");
    assert.equal((first?.data as { reason?: string }).reason, "insufficient_funds");
  });
});
