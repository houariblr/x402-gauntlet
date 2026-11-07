import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import { Keypair } from "@solana/web3.js";

import { V2_FIXTURE_REQUIREMENT } from "../fixtures/vulnerable-server-v2/server.js";
import { reencodeV2PaymentHeader } from "../src/merchant/scheme/forge-v2.js";
import { envelopeTransactionKey, transactionKey } from "../src/merchant/scheme/tx-key.js";
import { createV2PaymentScheme, normalizeRequirement } from "../src/merchant/scheme/v2-scheme.js";
import { decodeHeader } from "../src/merchant/scheme/v2-transport.js";

interface Ledger {
  claim(key: string): "new" | "duplicate" | "full";
  size(): number;
}
interface LedgerModule {
  transactionKey(base64: string): string;
  keyOfPaymentHeader(header: string): string | undefined;
  createPaymentLedger(options?: { ttlMs?: number; maxEntries?: number; now?: () => number }): Ledger;
  paymentLedgerMiddleware(ledger: Ledger): (req: unknown, res: unknown, next: () => void) => void;
}

// The example is plain JavaScript outside the TypeScript project; load it by URL.
const ledgerUrl = pathToFileURL(
  path.join(path.dirname(fileURLToPath(import.meta.url)), "../examples/seller/ledger.mjs"),
).href;
const mod = (await import(ledgerUrl)) as LedgerModule;

async function payment() {
  const scheme = createV2PaymentScheme({
    payer: Keypair.generate(),
    decimals: 6,
    getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
  });
  const built = await scheme.buildValid(normalizeRequirement(V2_FIXTURE_REQUIREMENT));
  const tx = decodeHeader<{ payload: { transaction: string } }>(built.header).payload.transaction;
  return { header: built.header, tx };
}

describe("example seller ledger: same key as the tool's own", () => {
  it("agrees with src/merchant/scheme/tx-key.ts on payments, variants and junk", async () => {
    const { header, tx } = await payment();
    assert.equal(mod.transactionKey(tx), transactionKey(tx));
    assert.equal(mod.keyOfPaymentHeader(header), envelopeTransactionKey(header));
    for (const v of reencodeV2PaymentHeader(header)) {
      assert.equal(mod.keyOfPaymentHeader(v.header), envelopeTransactionKey(v.header), v.name);
      assert.equal(mod.keyOfPaymentHeader(v.header), mod.keyOfPaymentHeader(header), v.name);
    }
    for (const junk of ["AAAA", "", "////", "AAAAAAAAAAAA"]) {
      assert.equal(mod.transactionKey(junk), transactionKey(junk), junk);
    }
    assert.equal(mod.keyOfPaymentHeader("not json"), undefined);
  });
});

describe("example seller ledger: claim", () => {
  it("one claim per key, atomically", () => {
    const ledger = mod.createPaymentLedger();
    assert.deepEqual([ledger.claim("a"), ledger.claim("a"), ledger.claim("b")], ["new", "duplicate", "new"]);
  });

  it("entries expire after the ttl, oldest first, without scanning everything", () => {
    let t = 1_000;
    const ledger = mod.createPaymentLedger({ ttlMs: 100, maxEntries: 10, now: () => t });
    assert.equal(ledger.claim("a"), "new");
    t += 50;
    assert.equal(ledger.claim("b"), "new");
    t += 60; // a (expiry 1100) is gone, b (expiry 1150) is not
    assert.equal(ledger.claim("a"), "new");
    assert.equal(ledger.claim("b"), "duplicate");
    assert.equal(ledger.size(), 2);
  });

  it("is bounded and refuses instead of evicting: an evicted payment could be replayed", () => {
    const ledger = mod.createPaymentLedger({ maxEntries: 3, now: () => 0 });
    assert.deepEqual(["a", "b", "c", "d"].map((k) => ledger.claim(k)), ["new", "new", "new", "full"]);
    assert.equal(ledger.claim("a"), "duplicate", "the oldest entry is still remembered");
    assert.equal(ledger.size(), 3);
  });
});

describe("example seller ledger: middleware", () => {
  function run(headers: Record<string, unknown>, ledger: Ledger) {
    const calls: { status?: number; body?: unknown; next: boolean; set?: unknown } = { next: false };
    const res = {
      status(code: number) {
        calls.status = code;
        return res;
      },
      set(name: string, value: string) {
        calls.set = [name, value];
        return res;
      },
      json(body: unknown) {
        calls.body = body;
        return res;
      },
    };
    mod.paymentLedgerMiddleware(ledger)({ headers }, res, () => {
      calls.next = true;
    });
    return calls;
  }

  it("lets unpaid requests through, refuses malformed headers, and never records them", async () => {
    const ledger = mod.createPaymentLedger();
    assert.equal(run({}, ledger).next, true);
    const bad = run({ "payment-signature": "garbage" }, ledger);
    assert.deepEqual([bad.status, bad.next], [400, false]);
    assert.equal(ledger.size(), 0, "garbage must not fill the ledger");
  });

  it("serves a payment once, whatever the envelope looks like, then answers 409", async () => {
    const { header } = await payment();
    const ledger = mod.createPaymentLedger();
    assert.equal(run({ "payment-signature": header }, ledger).next, true);
    for (const copy of [header, ...reencodeV2PaymentHeader(header).map((v) => v.header)]) {
      const r = run({ "payment-signature": copy }, ledger);
      assert.deepEqual([r.status, r.next], [409, false]);
    }
  });

  it("answers 503 with Retry-After when full, and 409 for what it already holds", async () => {
    const a = await payment();
    const b = await payment();
    const ledger = mod.createPaymentLedger({ maxEntries: 1 });
    assert.equal(run({ "payment-signature": a.header }, ledger).next, true);
    const full = run({ "payment-signature": b.header }, ledger);
    assert.deepEqual([full.status, full.next, full.set], [503, false, ["retry-after", "60"]]);
    assert.equal(run({ "payment-signature": a.header }, ledger).status, 409);
  });
});
