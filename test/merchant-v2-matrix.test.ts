import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { Keypair } from "@solana/web3.js";

import {
  startV2Fixture,
  V2_FIXTURE_FLAWS,
  type RunningV2Fixture,
  type V2FixtureFlaw,
} from "../fixtures/vulnerable-server-v2/server.js";
import { startFixtureServer } from "../fixtures/vulnerable-server/server.js";
import { loadAttacks, runGauntlet } from "../src/core/runner.js";
import type { Target, Verdict } from "../src/core/types.js";
import type { PaymentScheme } from "../src/merchant/scheme/payment-scheme.js";
import { createV2PaymentScheme } from "../src/merchant/scheme/v2-scheme.js";
import { v1PaymentScheme } from "../src/merchant/scheme/v1-scheme.js";
import { PAYMENT_REQUIRED_HEADER, encodeHeader } from "../src/merchant/scheme/v2-transport.js";

const attacksDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/merchant/attacks");

const closers: Array<() => Promise<void>> = [];
after(async () => {
  await Promise.all(closers.map((close) => close()));
});

/** A V2 scheme with a throwaway signer and no RPC: each payment gets a fresh random blockhash. */
function v2Scheme(): PaymentScheme {
  return createV2PaymentScheme({
    payer: Keypair.generate(),
    decimals: 6,
    getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
  });
}

function v2Target(fixture: RunningV2Fixture, over: Partial<Target> = {}): Target {
  return {
    name: "fixture-v2",
    baseUrl: fixture.baseUrl,
    resourcePath: fixture.resourcePath,
    failSettlementPath: `${fixture.resourcePath}?settlement=fail`,
    ...over,
  };
}

/** Runs every merchant attack, over V2, against a fixture with exactly `flaws` active. */
async function verdictsFor(flaws: readonly V2FixtureFlaw[]): Promise<Record<string, Verdict>> {
  const fixture = await startV2Fixture({ flaws });
  closers.push(() => fixture.close());
  const report = await runGauntlet(await loadAttacks(attacksDir), v2Target(fixture), { scheme: v2Scheme() });
  return Object.fromEntries(report.results.map((r) => [r.attackId, r.verdict]));
}

const ids = {
  race: "merchant-race",
  replay: "merchant-replay",
  reencoded: "merchant-replay-reencoded",
  settlement: "merchant-settlement",
  underpay: "merchant-underpay",
} as const;

const all = (v: Verdict): Record<string, Verdict> => ({
  [ids.race]: v,
  [ids.replay]: v,
  [ids.reencoded]: v,
  [ids.settlement]: v,
  [ids.underpay]: v,
});

describe("V2 attack matrix: each attack fires only on its own defect", () => {
  it("fixed server: everything resilient", async () => {
    assert.deepEqual(await verdictsFor([]), all("resilient"));
  });

  it("replay defect: replay, race and re-encoded replay (nothing is recorded), nothing else", async () => {
    assert.deepEqual(await verdictsFor(["replay"]), {
      ...all("resilient"),
      [ids.race]: "vulnerable",
      [ids.replay]: "vulnerable",
      [ids.reencoded]: "vulnerable",
    });
  });

  it("header-ledger defect: identical copies are caught, only the re-encoded replay gets through", async () => {
    assert.deepEqual(await verdictsFor(["header-ledger"]), { ...all("resilient"), [ids.reencoded]: "vulnerable" });
  });

  it("race defect alone: sequential replay is rejected, concurrent replay is not", async () => {
    assert.deepEqual(await verdictsFor(["race"]), { ...all("resilient"), [ids.race]: "vulnerable" });
  });

  it("trust-envelope defect: only underpay fires", async () => {
    assert.deepEqual(await verdictsFor(["trust-envelope"]), { ...all("resilient"), [ids.underpay]: "vulnerable" });
  });

  for (const flaw of ["underpay", "asset", "network"] as const) {
    it(`${flaw} defect: only underpay fires`, async () => {
      assert.deepEqual(await verdictsFor([flaw]), { ...all("resilient"), [ids.underpay]: "vulnerable" });
    });
  }

  it("serve-before-settle defect: only the settlement attack fires", async () => {
    assert.deepEqual(await verdictsFor(["serve-before-settle"]), {
      ...all("resilient"),
      [ids.settlement]: "vulnerable",
    });
  });

  it("all defects: everything vulnerable", async () => {
    assert.deepEqual(await verdictsFor([...V2_FIXTURE_FLAWS]), all("vulnerable"));
  });
});

describe("V2 attacks: evidence", () => {
  it("underpay names exactly the forged variants the server accepted, envelope and transaction alike", async () => {
    const fixture = await startV2Fixture({ flaws: ["asset"] });
    closers.push(() => fixture.close());
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ids.underpay);
    const report = await runGauntlet(attacks, v2Target(fixture), { scheme: v2Scheme() });
    // The `asset` flaw skips the asset check wherever it is made, so both wrong-asset payments get through.
    assert.match(report.results[0]?.summary ?? "", /2 of 7 .*envelope:wrong-asset, transaction:wrong-asset/);
  });

  it("a server that believes the envelope is fooled only by the payments whose transaction is wrong", async () => {
    const fixture = await startV2Fixture({ flaws: ["trust-envelope"] });
    closers.push(() => fixture.close());
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ids.underpay);
    const report = await runGauntlet(attacks, v2Target(fixture), { scheme: v2Scheme() });
    const result = report.results[0];
    assert.equal(result?.verdict, "vulnerable");
    // The envelope claims are still checked, so they are refused; the transaction is never read.
    assert.match(result?.summary ?? "", /3 of 7 .*transaction:one-unit-short, transaction:zero-amount, transaction:wrong-asset/);
    assert.match(result?.summary ?? "", /never read/);
    assert.doesNotMatch(result?.summary ?? "", /envelope:/);
  });

  it("every rejection is attributed to the defect it was meant to test", async () => {
    const fixture = await startV2Fixture();
    closers.push(() => fixture.close());
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ids.underpay);
    const report = await runGauntlet(attacks, v2Target(fixture), { scheme: v2Scheme() });
    const variants = (report.results[0]?.evidence ?? []).filter((e) => e.label !== "control");
    // 4 envelope claims + 3 transactions that pay the wrong thing under an honest envelope
    assert.equal(variants.length, 7);
    for (const e of variants) assert.equal((e.data as { attributed: unknown }).attributed, true, e.label);
  });

  it("replay and race record a reference that is a digest, never the transaction", async () => {
    const fixture = await startV2Fixture({ flaws: ["replay"] });
    closers.push(() => fixture.close());
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ids.replay);
    const report = await runGauntlet(attacks, v2Target(fixture), { scheme: v2Scheme() });
    const first = report.results[0]?.evidence.find((e) => e.label === "first-attempt");
    assert.match((first?.data as { reference: string }).reference, /^[a-f0-9]{64}$/);
  });

  it("the settlement attack reports the failed settlement it provoked", async () => {
    const fixture = await startV2Fixture({ flaws: ["serve-before-settle"] });
    closers.push(() => fixture.close());
    const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === ids.settlement);
    const report = await runGauntlet(attacks, v2Target(fixture), { scheme: v2Scheme() });
    const failed = report.results[0]?.evidence.find((e) => e.label === "failed-settlement");
    assert.deepEqual(failed?.data, {
      status: 200,
      settled: false,
      settlementError: "simulated-settlement-failure",
    });
  });
});

describe("merchant-settlement: when it cannot judge", () => {
  const settlementOnly = async () => (await loadAttacks(attacksDir)).filter((a) => a.id === ids.settlement);

  it("is skipped when the target has no known way to fail settlement", async () => {
    const fixture = await startV2Fixture({ flaws: ["serve-before-settle"] });
    closers.push(() => fixture.close());
    const { failSettlementPath: _none, ...target } = v2Target(fixture);
    const report = await runGauntlet(await settlementOnly(), target, { scheme: v2Scheme() });
    assert.equal(report.results[0]?.verdict, "skipped");
  });

  it("is inconclusive when settlement did not fail on the route it was told fails", async () => {
    const fixture = await startV2Fixture({ flaws: ["serve-before-settle"] });
    closers.push(() => fixture.close());
    // The normal route settles, so there is no failed settlement to judge.
    const target = v2Target(fixture, { failSettlementPath: fixture.resourcePath });
    const report = await runGauntlet(await settlementOnly(), target, { scheme: v2Scheme() });
    assert.equal(report.results[0]?.verdict, "inconclusive");
    assert.match(report.results[0]?.summary ?? "", /settlement did not fail/);
  });

  it("is skipped on V1: the mock protocol reports no settlement result", async () => {
    const server = await startFixtureServer({ mode: "vulnerable" });
    closers.push(() => server.close());
    const target: Target = {
      name: "fixture-v1",
      baseUrl: server.baseUrl,
      resourcePath: server.resourcePath,
      failSettlementPath: server.resourcePath,
    };
    const report = await runGauntlet(await settlementOnly(), target, { scheme: v1PaymentScheme });
    assert.equal(report.results[0]?.verdict, "skipped");
    assert.match(report.results[0]?.summary ?? "", /no settlement result/);
  });

  it("is skipped when a V2 server answers 200 without any PAYMENT-RESPONSE", async () => {
    const fixture = await startV2Fixture();
    closers.push(() => fixture.close());
    const requirement = {
      scheme: "exact",
      network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
      amount: "1000",
      payTo: Keypair.generate().publicKey.toBase58(),
      asset: Keypair.generate().publicKey.toBase58(),
    };
    const silent: Server = createServer((req, res) => {
      if (typeof req.headers["payment-signature"] === "string") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      } else {
        res.writeHead(402, { [PAYMENT_REQUIRED_HEADER]: encodeHeader({ x402Version: 2, accepts: [requirement] }) });
        res.end("{}");
      }
    });
    await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", resolve));
    closers.push(() => new Promise<void>((resolve) => silent.close(() => resolve())));
    const address = silent.address();
    assert.ok(address && typeof address !== "string");
    const target: Target = {
      name: "silent",
      baseUrl: `http://127.0.0.1:${address.port}`,
      resourcePath: "/r",
      failSettlementPath: "/r",
    };
    const report = await runGauntlet(await settlementOnly(), target, { scheme: v2Scheme() });
    assert.equal(report.results[0]?.verdict, "skipped");
    assert.match(report.results[0]?.summary ?? "", /no settlement result/);
  });
});
