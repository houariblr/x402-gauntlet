import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { startFixtureServer, type FixtureServer } from "../fixtures/vulnerable-server/server.js";
import { decodePayment } from "../src/merchant/client.js";
import { loadAttacks, runGauntlet } from "../src/core/runner.js";
import type { Result } from "../src/core/types.js";

const attacksDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src/merchant/attacks",
);

const requirement = {
  scheme: "exact",
  network: "stub-net",
  maxAmountRequired: "1000",
  resource: "/stub",
  payTo: "stub-payee",
  asset: "stub-asset",
};

interface Stub {
  readonly baseUrl: string;
  close(): Promise<void>;
}
const toClose: Array<{ close(): Promise<void> }> = [];
after(async () => {
  await Promise.all(toClose.map((s) => s.close()));
});

/** A tiny x402-ish server whose payment handling is supplied by the test. */
async function startStub(onPayment: (nonce: string, index: number) => { status: number; error?: string }): Promise<Stub> {
  let index = 0;
  const server: Server = createServer((req, res) => {
    const header = req.headers["x-payment"];
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (typeof header !== "string") return send(402, { accepts: [requirement] });
    const env = decodePayment(header) as { payload: { nonce: string } };
    const verdict = onPayment(env.payload.nonce, index++);
    if (verdict.status === 200) return send(200, { ok: true });
    return send(verdict.status, { accepts: [requirement], ...(verdict.error ? { error: verdict.error } : {}) });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const stub: Stub = {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => new Promise((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
  toClose.push(stub);
  return stub;
}

async function runAttack(id: string, baseUrl: string, resourcePath = "/stub"): Promise<Result> {
  const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === id);
  const report = await runGauntlet(attacks, { name: "stub", baseUrl, resourcePath });
  const result = report.results[0];
  assert.ok(result, "attack produced a result");
  return result;
}

describe("merchant-race: repeated rounds", () => {
  it("is resilient only after every round serves exactly one", async () => {
    const fixture: FixtureServer = await startFixtureServer({ mode: "fixed" });
    toClose.push(fixture);
    const r = await runAttack("merchant-race", fixture.baseUrl, fixture.resourcePath);
    assert.equal(r.verdict, "resilient");
    assert.equal(r.evidence.length, 3);
    for (const e of r.evidence) assert.equal((e.data as { served: number }).served, 1);
  });

  it("stops at the first leaking round", async () => {
    const fixture = await startFixtureServer({ mode: "fixed", flaws: ["race"] });
    toClose.push(fixture);
    const r = await runAttack("merchant-race", fixture.baseUrl, fixture.resourcePath);
    assert.equal(r.verdict, "vulnerable");
    assert.equal(r.evidence.length, 1);
    assert.match(r.summary, /^round 1:/);
  });

  it("catches a defect that only appears after a clean first round", async () => {
    const seen = new Set<string>();
    const served = new Set<string>();
    const stub = await startStub((nonce) => {
      seen.add(nonce);
      if (seen.size >= 2) return { status: 200 }; // from round 2 on, nothing is recorded
      if (served.has(nonce)) return { status: 402, error: "payment already used" };
      served.add(nonce);
      return { status: 200 };
    });
    const r = await runAttack("merchant-race", stub.baseUrl);
    assert.equal(r.verdict, "vulnerable");
    assert.match(r.summary, /^round 2:/);
    assert.equal(r.evidence.length, 2);
  });

  it("says in the verdict when a round needed a new payment", async () => {
    const seenNonces: string[] = [];
    const served = new Set<string>();
    const stub = await startStub((nonce) => {
      if (!seenNonces.includes(nonce)) seenNonces.push(nonce);
      if (seenNonces.indexOf(nonce) === 1) return { status: 402, error: "settlement_pending" }; // 2nd payment refused
      if (served.has(nonce)) return { status: 402, error: "payment already used" };
      served.add(nonce);
      return { status: 200 };
    });
    const r = await runAttack("merchant-race", stub.baseUrl);
    assert.equal(r.verdict, "resilient");
    assert.match(r.summary, /1 earlier payment\(s\) were refused and replaced \(round 2: 1; reasons given: "settlement_pending"\)/);
    assert.match(r.summary, /4 payments were signed in all/);
  });

  it("keeps the plain verdict when no round needed a new payment", async () => {
    const fixture: FixtureServer = await startFixtureServer({ mode: "fixed" });
    toClose.push(fixture);
    const r = await runAttack("merchant-race", fixture.baseUrl, fixture.resourcePath);
    assert.equal(r.summary, "exactly 1 of 10 concurrent requests was served in each of 3 rounds");
  });

  it("is inconclusive when a later round is never accepted", async () => {
    const seen = new Set<string>();
    const served = new Set<string>();
    const stub = await startStub((nonce) => {
      seen.add(nonce);
      if (seen.size >= 2) return { status: 402, error: "rate limited" };
      if (served.has(nonce)) return { status: 402, error: "payment already used" };
      served.add(nonce);
      return { status: 200 };
    });
    const r = await runAttack("merchant-race", stub.baseUrl);
    assert.equal(r.verdict, "inconclusive");
    assert.match(r.summary, /^round 2:/);
  });
});

describe("merchant-underpay: rejection must be for the right reason", () => {
  /** Accepts the control payment, then rejects every other payment with `error`. */
  const rejectAfterControl = (error?: string) => startStub((_n, i) => (i === 0 ? { status: 200 } : { status: 402, ...(error ? { error } : {}) }));

  it("is inconclusive when every variant is rejected for an unrelated reason", async () => {
    const stub = await rejectAfterControl("invalid signature");
    const r = await runAttack("merchant-underpay", stub.baseUrl);
    assert.equal(r.verdict, "inconclusive");
    assert.match(r.summary, /not for the expected defect/);
    assert.match(r.summary, /one-unit-short \("invalid signature"\)/);
  });

  it("counts a generic requirements-mismatch refusal as the expected defect (seen live from the x402 middleware)", async () => {
    const stub = await rejectAfterControl("No matching payment requirements");
    const r = await runAttack("merchant-underpay", stub.baseUrl);
    assert.equal(r.verdict, "resilient");
    for (const e of r.evidence.filter((x) => x.label !== "control")) {
      assert.equal((e.data as { attributed: boolean }).attributed, true, e.label);
    }
  });

  it("stays resilient, and says so, when the server discloses no reason", async () => {
    const stub = await rejectAfterControl();
    const r = await runAttack("merchant-underpay", stub.baseUrl);
    assert.equal(r.verdict, "resilient");
    assert.match(r.summary, /no reason disclosed for one-unit-short, zero-amount, wrong-asset, wrong-network/);
  });

  it("an accepted invalid payment is still vulnerable even if others are misattributed", async () => {
    const stub = await startStub((_n, i) => (i === 0 || i === 2 ? { status: 200 } : { status: 402, error: "invalid signature" }));
    const r = await runAttack("merchant-underpay", stub.baseUrl);
    assert.equal(r.verdict, "vulnerable");
    assert.match(r.summary, /zero-amount/);
  });

  it("records attribution in the evidence on the fixed fixture", async () => {
    const fixture = await startFixtureServer({ mode: "fixed" });
    toClose.push(fixture);
    const r = await runAttack("merchant-underpay", fixture.baseUrl, fixture.resourcePath);
    assert.equal(r.verdict, "resilient");
    const variants = r.evidence.filter((e) => e.label !== "control");
    assert.equal(variants.length, 4);
    for (const e of variants) assert.equal((e.data as { attributed: boolean }).attributed, true, e.label);
  });
});
