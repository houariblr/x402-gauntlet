import assert from "node:assert/strict";
import { describe, it, after } from "node:test";

import { Keypair, VersionedTransaction } from "@solana/web3.js";

import { startV2Fixture, V2_FIXTURE_REQUIREMENT, type V2FixtureFlaw } from "../fixtures/vulnerable-server-v2/server.js";
import {
  forgeV2TransactionPayment,
  isTransactionDefect,
  TRANSACTION_DEFECTS,
  type TransactionDefect,
} from "../src/merchant/scheme/forge-tx-v2.js";
import { v1PaymentScheme } from "../src/merchant/scheme/v1-scheme.js";
import { buildSolanaV2Payment } from "../src/merchant/scheme/solana-v2.js";
import { inspectTransfer } from "../src/merchant/scheme/tx-inspect.js";
import { createV2PaymentScheme } from "../src/merchant/scheme/v2-scheme.js";
import { decodeHeader, PAYMENT_SIGNATURE_HEADER, type PaymentRequirementV2 } from "../src/merchant/scheme/v2-transport.js";

const closers: Array<() => Promise<void>> = [];
after(async () => {
  await Promise.all(closers.map((close) => close()));
});

const payer = Keypair.generate();
const getBlockhash = async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 });
const options = (requirement: PaymentRequirementV2 = V2_FIXTURE_REQUIREMENT) => ({
  requirement,
  payer,
  getBlockhash,
  decimals: 6,
});

type Envelope = { accepted: PaymentRequirementV2; payload: { transaction: string } };

describe("inspectTransfer", () => {
  it("reads what an honest payment transfers", async () => {
    const honest = await buildSolanaV2Payment(options());
    const t = inspectTransfer(honest.transactionBase64);
    assert.equal(t?.amount, 1000n);
    assert.equal(t?.mint, V2_FIXTURE_REQUIREMENT.asset);
    assert.equal(t?.decimals, 6);
    assert.equal(t?.instructionCount, 3);
  });

  it("is undefined for anything that is not such a transaction", () => {
    for (const junk of ["", "AAAA", Buffer.from("local-only-transaction").toString("base64")]) {
      assert.equal(inspectTransfer(junk), undefined, junk);
    }
  });
});

describe("forgeV2TransactionPayment: honest envelope, wrong transaction", () => {
  const expected: Record<TransactionDefect, (t: NonNullable<ReturnType<typeof inspectTransfer>>) => void> = {
    "tx-underpay-one-unit": (t) => {
      assert.equal(t.amount, 999n);
      assert.equal(t.mint, V2_FIXTURE_REQUIREMENT.asset);
    },
    "tx-zero-amount": (t) => {
      assert.equal(t.amount, 0n);
      assert.equal(t.mint, V2_FIXTURE_REQUIREMENT.asset);
    },
    "tx-wrong-asset": (t) => {
      assert.equal(t.amount, 1000n);
      assert.notEqual(t.mint, V2_FIXTURE_REQUIREMENT.asset);
    },
  };

  for (const defect of TRANSACTION_DEFECTS) {
    it(`${defect}: the envelope still says exactly what the server asked for`, async () => {
      const forged = await forgeV2TransactionPayment(options(), defect);
      const envelope = decodeHeader<Envelope>(forged.header);
      assert.deepEqual(envelope.accepted, V2_FIXTURE_REQUIREMENT);
      assert.equal(envelope.payload.transaction, forged.transactionBase64);
      const transfer = inspectTransfer(forged.transactionBase64);
      assert.ok(transfer, "still a well-formed three-instruction transfer");
      expected[defect](transfer);
    });
  }

  it("tx-zero-amount is signed again by the payer after the amount changed", async () => {
    const forged = await forgeV2TransactionPayment(options(), "tx-zero-amount");
    const tx = VersionedTransaction.deserialize(Buffer.from(forged.transactionBase64, "base64"));
    const keys = tx.message.staticAccountKeys.map((k) => k.toBase58());
    const slot = keys.indexOf(payer.publicKey.toBase58());
    assert.ok(slot > 0 && slot < tx.signatures.length);
    assert.ok(tx.signatures[slot]?.some((b) => b !== 0), "the payer's slot is filled");
    assert.ok(tx.signatures[0]?.every((b) => b === 0), "the fee payer's slot is left to the facilitator");
  });

  it("one unit short of a one-unit price is a zero transfer, not an error", async () => {
    const one = { ...V2_FIXTURE_REQUIREMENT, amount: "1" };
    const forged = await forgeV2TransactionPayment(options(one), "tx-underpay-one-unit");
    assert.equal(inspectTransfer(forged.transactionBase64)?.amount, 0n);
  });

  it("refuses to underpay a price that is not a positive integer", async () => {
    await assert.rejects(
      () => forgeV2TransactionPayment(options({ ...V2_FIXTURE_REQUIREMENT, amount: "0" }), "tx-underpay-one-unit"),
      /non-positive/,
    );
  });

  it("leaves the honest builder strict: it still refuses a zero amount", async () => {
    await assert.rejects(() => buildSolanaV2Payment(options({ ...V2_FIXTURE_REQUIREMENT, amount: "0" })), /positive integer/);
  });

  it("isTransactionDefect tells the two families apart", () => {
    assert.equal(isTransactionDefect("tx-wrong-asset"), true);
    assert.equal(isTransactionDefect("wrong-asset"), false);
  });
});

describe("what a scheme offers", () => {
  const v2 = createV2PaymentScheme({ payer, getBlockhash, decimals: 6 });

  it("V2 makes both families and says which scope each has", () => {
    assert.equal(v2.supportsDefect?.("tx-zero-amount"), true);
    assert.equal(v2.defectScope?.("tx-zero-amount"), "transaction");
    assert.equal(v2.defectScope?.("zero-amount"), "envelope");
  });

  it("a custom forge builder is not asked for what it was not written for", () => {
    const custom = createV2PaymentScheme({
      payer,
      getBlockhash,
      decimals: 6,
      buildForged: async () => {
        throw new Error("unused");
      },
    });
    assert.equal(custom.supportsDefect?.("tx-zero-amount"), false);
    assert.equal(custom.supportsDefect?.("zero-amount"), true);
  });

  it("V1 declares nothing, so it only ever gets the four defects it can sign", async () => {
    assert.equal(v1PaymentScheme.supportsDefect, undefined);
    const requirement = {
      scheme: "exact",
      network: "n",
      amount: "5",
      payTo: "p",
      asset: "a",
      raw: { maxAmountRequired: "5" },
    };
    await assert.rejects(() => v1PaymentScheme.buildForged(requirement, "tx-zero-amount"), /no transaction to forge/);
  });
});

describe("the V2 fixture judges the transaction, not the claim", () => {
  async function send(flaws: readonly V2FixtureFlaw[], defect: TransactionDefect) {
    const fixture = await startV2Fixture({ flaws });
    closers.push(() => fixture.close());
    const forged = await forgeV2TransactionPayment(options(), defect);
    const reply = await fetch(new URL(fixture.resourcePath, fixture.baseUrl), {
      headers: { [PAYMENT_SIGNATURE_HEADER]: forged.header },
    });
    return { status: reply.status, body: (await reply.json()) as { error?: string }, fixture };
  }

  const cases: ReadonlyArray<readonly [TransactionDefect, string, V2FixtureFlaw]> = [
    ["tx-underpay-one-unit", "amount-mismatch", "underpay"],
    ["tx-zero-amount", "amount-mismatch", "underpay"],
    ["tx-wrong-asset", "asset-mismatch", "asset"],
  ];

  for (const [defect, reason, flaw] of cases) {
    it(`${defect}: refused as ${reason}, and served only by a server that skips that check`, async () => {
      const fixed = await send([], defect);
      assert.deepEqual([fixed.status, fixed.body.error], [402, reason]);
      assert.equal(fixed.fixture.events.length, 0, "nothing was served or recorded");

      assert.equal((await send(["trust-envelope"], defect)).status, 200, "believing the envelope is enough");
      assert.equal((await send([flaw], defect)).status, 200, `the ${flaw} flaw skips this check too`);
    });
  }

  it("a payload that is not a transfer at all is refused", async () => {
    const fixture = await startV2Fixture();
    closers.push(() => fixture.close());
    const header = Buffer.from(
      JSON.stringify({
        x402Version: 2,
        accepted: V2_FIXTURE_REQUIREMENT,
        payload: { transaction: Buffer.from("local-only-transaction").toString("base64") },
      }),
    ).toString("base64");
    const reply = await fetch(new URL(fixture.resourcePath, fixture.baseUrl), { headers: { [PAYMENT_SIGNATURE_HEADER]: header } });
    assert.equal(reply.status, 402);
    assert.equal(((await reply.json()) as { error: string }).error, "invalid-transaction");
  });
});
