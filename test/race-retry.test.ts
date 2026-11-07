import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { Keypair } from "@solana/web3.js";

import { loadAttacks, runGauntlet } from "../src/core/runner.js";
import { MAX_RETRIES } from "../src/merchant/attacks/race.js";
import { createV2PaymentScheme } from "../src/merchant/scheme/v2-scheme.js";
import { PAYMENT_REQUIRED_HEADER, encodeHeader } from "../src/merchant/scheme/v2-transport.js";

const attacksDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/merchant/attacks");

const closers: Array<() => Promise<void>> = [];
after(async () => {
  await Promise.all(closers.map((close) => close()));
});

const requirement = {
  scheme: "exact",
  network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  amount: "1000",
  payTo: Keypair.generate().publicKey.toBase58(),
  asset: Keypair.generate().publicKey.toBase58(),
};

/**
 * A server whose answer to each DISTINCT payment is decided by `verdict(n)`, n counting payments from 1:
 * "refuse" answers 402 with a reason to every copy; "serve" answers 200 to the first copy and 409 to the rest.
 */
async function server(verdict: (n: number) => "refuse" | "serve") {
  const payments = new Map<string, { n: number; served: boolean }>();
  const http: Server = createServer((req, res) => {
    const header = req.headers["payment-signature"];
    if (typeof header !== "string") {
      res.writeHead(402, { [PAYMENT_REQUIRED_HEADER]: encodeHeader({ x402Version: 2, accepts: [requirement] }) });
      res.end("{}");
      return;
    }
    let entry = payments.get(header);
    if (!entry) {
      entry = { n: payments.size + 1, served: false };
      payments.set(header, entry);
    }
    if (verdict(entry.n) === "refuse") {
      res.writeHead(402, { "content-type": "application/json" });
      res.end('{"error":"stale_blockhash"}');
    } else if (entry.served) {
      res.writeHead(409, { "content-type": "application/json" });
      res.end('{"error":"payment-already-used"}');
    } else {
      entry.served = true;
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{}");
    }
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  closers.push(() => new Promise<void>((resolve) => http.close(() => resolve())));
  const address = http.address();
  assert.ok(address && typeof address !== "string");
  return { baseUrl: `http://127.0.0.1:${address.port}`, payments };
}

async function race(baseUrl: string) {
  const attacks = (await loadAttacks(attacksDir)).filter((a) => a.id === "merchant-race");
  const scheme = createV2PaymentScheme({
    payer: Keypair.generate(),
    decimals: 6,
    getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
  });
  const report = await runGauntlet(attacks, { name: "t", baseUrl, resourcePath: "/r" }, { scheme });
  const result = report.results[0];
  assert.ok(result);
  return result;
}

describe("merchant-race: a round where nothing was served", () => {
  it("is repeated with a new payment, and the refusal reason is on record", async () => {
    const { baseUrl, payments } = await server((n) => (n === 1 ? "refuse" : "serve"));
    const result = await race(baseUrl);
    assert.equal(result.verdict, "resilient", result.summary);
    // payment 1 refused, then one payment per round for three rounds
    assert.equal(payments.size, 4);
    const labels = result.evidence.map((e) => e.label);
    assert.deepEqual(labels, ["round-1", "round-1-attempt-2", "round-2", "round-3"]);
    const first = result.evidence[0]?.data as { served: number; attempt: number; reasons: Record<string, number> };
    assert.deepEqual([first.attempt, first.served, first.reasons], [1, 0, { stale_blockhash: 10 }]);
  });

  it("is inconclusive when it keeps happening, after a bounded number of payments, naming the reason", async () => {
    const { baseUrl, payments } = await server(() => "refuse");
    const result = await race(baseUrl);
    assert.equal(result.verdict, "inconclusive");
    assert.equal(payments.size, 1 + MAX_RETRIES, "one payment, then only the allowed repeats");
    assert.match(result.summary, /never accepted \(statuses: 402; reasons given: "stale_blockhash"\), even after 2 new payment\(s\)/);
  });

  it("still finds the race on a repeated round", async () => {
    // Payment 1 is refused; every later payment is served to every copy: nothing is recorded.
    const open = createServer((req, res) => {
      const header = req.headers["payment-signature"];
      if (typeof header !== "string") {
        res.writeHead(402, { [PAYMENT_REQUIRED_HEADER]: encodeHeader({ x402Version: 2, accepts: [requirement] }) });
        res.end("{}");
        return;
      }
      seen.add(header);
      if (seen.size === 1) {
        res.writeHead(402, { "content-type": "application/json" });
        res.end('{"error":"stale_blockhash"}');
      } else {
        res.writeHead(200, { "content-type": "application/json" });
        res.end("{}");
      }
    });
    const seen = new Set<string>();
    await new Promise<void>((resolve) => open.listen(0, "127.0.0.1", resolve));
    closers.push(() => new Promise<void>((resolve) => open.close(() => resolve())));
    const address = open.address();
    assert.ok(address && typeof address !== "string");
    const result = await race(`http://127.0.0.1:${address.port}`);
    assert.equal(result.verdict, "vulnerable");
    assert.match(result.summary, /^round 1: 10 of 10 concurrent requests/);
  });
});
