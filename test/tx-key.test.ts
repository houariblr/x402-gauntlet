import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { Keypair } from "@solana/web3.js";

import { V2_FIXTURE_REQUIREMENT } from "../fixtures/vulnerable-server-v2/server.js";
import { envelopeTransactionKey, transactionKey } from "../src/merchant/scheme/tx-key.js";
import { reencodeV2PaymentHeader } from "../src/merchant/scheme/forge-v2.js";
import { createV2PaymentScheme, normalizeRequirement } from "../src/merchant/scheme/v2-scheme.js";
import { decodeHeader } from "../src/merchant/scheme/v2-transport.js";

function scheme() {
  return createV2PaymentScheme({
    payer: Keypair.generate(),
    decimals: 6,
    getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
  });
}

async function payment() {
  const built = await scheme().buildValid(normalizeRequirement(V2_FIXTURE_REQUIREMENT));
  const envelope = decodeHeader<{ payload: { transaction: string } }>(built.header);
  return { header: built.header, transaction: envelope.payload.transaction };
}

describe("transactionKey", () => {
  it("is the same for every spelling of one signed transaction", async () => {
    const { header, transaction } = await payment();
    const key = transactionKey(transaction);
    assert.match(key, /^[a-f0-9]{64}$/);

    // other base64 spellings of the same bytes
    assert.equal(transactionKey(transaction.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")), key);
    assert.equal(transactionKey(`${transaction.slice(0, 10)}\n${transaction.slice(10)}`), key);

    // every re-encoded envelope carries the same transaction, hence the same key
    for (const variant of reencodeV2PaymentHeader(header)) {
      assert.equal(envelopeTransactionKey(variant.header), key, variant.name);
    }
  });

  it("ignores the signature slots: a sender can write anything into a slot it does not own", async () => {
    const { transaction } = await payment();
    const wire = Buffer.from(transaction, "base64");
    // slot 0 is the fee payer's: empty when the client sends the payment
    assert.deepEqual([...wire.subarray(1, 65)], new Array(64).fill(0));
    const tampered = Buffer.from(wire);
    tampered.fill(7, 1, 65);
    assert.equal(transactionKey(tampered.toString("base64")), transactionKey(transaction));
  });

  it("differs for a different payment", async () => {
    const a = await payment();
    const b = await payment();
    assert.notEqual(transactionKey(a.transaction), transactionKey(b.transaction));
  });

  it("falls back to the hash of the bytes for something that is not a transaction", () => {
    assert.match(transactionKey("AAAA"), /^[a-f0-9]{64}$/);
    assert.equal(transactionKey("AAAA"), transactionKey("AAAA"));
    assert.notEqual(transactionKey("AAAA"), transactionKey("AAAB"));
  });
});

describe("envelopeTransactionKey", () => {
  it("is undefined when there is no transaction to key on", () => {
    for (const header of [
      "",
      "not base64 json",
      Buffer.from("null").toString("base64"),
      Buffer.from("{}").toString("base64"),
      Buffer.from(JSON.stringify({ payload: { transaction: "" } })).toString("base64"),
      Buffer.from(JSON.stringify({ payload: { transaction: 5 } })).toString("base64"),
    ]) {
      assert.equal(envelopeTransactionKey(header), undefined, header);
    }
  });
});
