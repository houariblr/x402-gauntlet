import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  ComputeBudgetProgram,
  Keypair,
  TransactionMessage,
  VersionedTransaction,
} from "@solana/web3.js";
import {
  TOKEN_2022_PROGRAM_ID,
  TOKEN_PROGRAM_ID,
  TokenInstruction,
  decodeTransferCheckedInstruction,
  getAssociatedTokenAddressSync,
} from "@solana/spl-token";

import {
  DEFAULT_COMPUTE_UNIT_LIMIT,
  DEFAULT_COMPUTE_UNIT_PRICE_MICROLAMPORTS,
  buildSolanaV2Payment,
  type BuildSolanaV2PaymentOptions,
} from "../src/merchant/scheme/solana-v2.js";
import { decodeHeader } from "../src/merchant/scheme/v2-transport.js";
import type { PaymentRequirementV2 } from "../src/merchant/scheme/v2-transport.js";

// Any valid base58-encoded 32-byte value works here: the builder only encodes it into the message.
const stubBlockhash = async () => ({
  blockhash: Keypair.generate().publicKey.toBase58(),
  lastValidBlockHeight: 1,
});

const payer = Keypair.generate();
const payTo = Keypair.generate();
const mint = Keypair.generate();

const baseReq: PaymentRequirementV2 = {
  scheme: "exact",
  network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  amount: "2500000",
  payTo: payTo.publicKey.toBase58(),
  asset: mint.publicKey.toBase58(),
};

const build = (over: Partial<BuildSolanaV2PaymentOptions> = {}) =>
  buildSolanaV2Payment({ requirement: baseReq, payer, getBlockhash: stubBlockhash, decimals: 6, ...over });

const decode = (base64: string): VersionedTransaction =>
  VersionedTransaction.deserialize(Buffer.from(base64, "base64"));

const isEmptySignature = (sig: Uint8Array): boolean => sig.every((b) => b === 0);

describe("buildSolanaV2Payment: the transaction a facilitator checks", () => {
  it("has exactly three instructions: compute limit, compute price, TransferChecked", async () => {
    const tx = decode((await build()).transactionBase64);
    const ixs = TransactionMessage.decompile(tx.message).instructions;
    assert.equal(ixs.length, 3);

    const [limit, price, transfer] = ixs;
    assert.ok(limit && price && transfer);
    assert.ok(limit.programId.equals(ComputeBudgetProgram.programId));
    assert.equal(limit.data[0], 2); // SetComputeUnitLimit
    assert.equal(limit.data.length, 5);
    assert.ok(price.programId.equals(ComputeBudgetProgram.programId));
    assert.equal(price.data[0], 3); // SetComputeUnitPrice
    assert.equal(price.data.length, 9);
    assert.ok(transfer.programId.equals(TOKEN_PROGRAM_ID));
    assert.equal(transfer.data[0], TokenInstruction.TransferChecked);
  });

  it("uses the default compute budget unless told otherwise, and honours overrides", async () => {
    const read = async (over: Partial<BuildSolanaV2PaymentOptions>) => {
      const ixs = TransactionMessage.decompile(decode((await build(over)).transactionBase64).message).instructions;
      return { units: ixs[0]?.data.readUInt32LE(1), price: ixs[1]?.data.readBigUInt64LE(1) };
    };
    assert.deepEqual(await read({}), {
      units: DEFAULT_COMPUTE_UNIT_LIMIT,
      price: BigInt(DEFAULT_COMPUTE_UNIT_PRICE_MICROLAMPORTS),
    });
    assert.deepEqual(await read({ computeUnitLimit: 30_000, computeUnitPriceMicroLamports: 7 }), {
      units: 30_000,
      price: 7n,
    });
  });

  it("transfers exactly the requested amount, with the mint's decimals, from the payer's account to the recipient's", async () => {
    const tx = decode((await build({ decimals: 6 })).transactionBase64);
    const transfer = TransactionMessage.decompile(tx.message).instructions[2];
    assert.ok(transfer);
    const decoded = decodeTransferCheckedInstruction(transfer, TOKEN_PROGRAM_ID);
    assert.equal(decoded.data.amount, BigInt(baseReq.amount));
    assert.equal(decoded.data.decimals, 6);
    assert.ok(decoded.keys.mint.pubkey.equals(mint.publicKey));
    assert.ok(decoded.keys.owner.pubkey.equals(payer.publicKey));
    assert.ok(decoded.keys.source.pubkey.equals(getAssociatedTokenAddressSync(mint.publicKey, payer.publicKey)));
    assert.ok(decoded.keys.destination.pubkey.equals(getAssociatedTokenAddressSync(mint.publicKey, payTo.publicKey)));
  });

  it("never creates the destination account", async () => {
    const tx = decode((await build()).transactionBase64);
    const programs = TransactionMessage.decompile(tx.message).instructions.map((i) => i.programId.toBase58());
    assert.deepEqual(programs, [
      ComputeBudgetProgram.programId.toBase58(),
      ComputeBudgetProgram.programId.toBase58(),
      TOKEN_PROGRAM_ID.toBase58(),
    ]);
  });

  it("with Token-2022, both the program and the derived accounts change", async () => {
    const tx = decode((await build({ tokenProgramId: TOKEN_2022_PROGRAM_ID })).transactionBase64);
    const transfer = TransactionMessage.decompile(tx.message).instructions[2];
    assert.ok(transfer);
    assert.ok(transfer.programId.equals(TOKEN_2022_PROGRAM_ID));
    const decoded = decodeTransferCheckedInstruction(transfer, TOKEN_2022_PROGRAM_ID);
    assert.ok(
      decoded.keys.destination.pubkey.equals(
        getAssociatedTokenAddressSync(mint.publicKey, payTo.publicKey, true, TOKEN_2022_PROGRAM_ID),
      ),
    );
  });
});

describe("buildSolanaV2Payment: signing and the fee payer", () => {
  it("fully signs when no separate fee payer is given", async () => {
    const result = await build();
    assert.equal(result.fullySigned, true);
    assert.equal(result.feePayer, payer.publicKey.toBase58());
    const tx = decode(result.transactionBase64);
    assert.equal(tx.message.header.numRequiredSignatures, 1);
    assert.equal(isEmptySignature(tx.signatures[0] ?? new Uint8Array(64)), false);
  });

  it("with extra.feePayer: that account pays, and only the payer's signature is filled in", async () => {
    const feePayer = Keypair.generate();
    const req: PaymentRequirementV2 = { ...baseReq, extra: { feePayer: feePayer.publicKey.toBase58() } };
    const result = await build({ requirement: req });
    assert.equal(result.fullySigned, false);
    assert.equal(result.feePayer, feePayer.publicKey.toBase58());

    const tx = decode(result.transactionBase64);
    assert.equal(tx.message.header.numRequiredSignatures, 2);
    assert.ok(tx.message.staticAccountKeys[0]?.equals(feePayer.publicKey), "the fee payer is the first account");
    assert.equal(isEmptySignature(tx.signatures[0] ?? new Uint8Array(64)), true, "the facilitator's slot is empty");
    assert.equal(isEmptySignature(tx.signatures[1] ?? new Uint8Array(64)), false, "the payer's slot is signed");
  });

  it("keeps the fee payer out of every instruction's accounts", async () => {
    const feePayer = Keypair.generate();
    const req: PaymentRequirementV2 = { ...baseReq, extra: { feePayer: feePayer.publicKey.toBase58() } };
    const tx = decode((await build({ requirement: req })).transactionBase64);
    for (const ix of TransactionMessage.decompile(tx.message).instructions) {
      assert.equal(ix.keys.some((k) => k.pubkey.equals(feePayer.publicKey)), false);
    }
  });

  it("refuses a fee payer that shows up in the transfer's accounts (here: the mint)", async () => {
    // A fee payer that equals the mint shows up in the TransferChecked accounts.
    const req: PaymentRequirementV2 = { ...baseReq, extra: { feePayer: mint.publicKey.toBase58() } };
    await assert.rejects(build({ requirement: req }), /fee payer appears/);
  });
});

describe("buildSolanaV2Payment: envelope", () => {
  it("produces a header that decodes to a V2 envelope carrying the base64 transaction", async () => {
    const result = await build();
    const decoded = decodeHeader<{ x402Version: number; accepted: PaymentRequirementV2; payload: { transaction: string } }>(
      result.header,
    );
    assert.equal(decoded.x402Version, 2);
    assert.deepEqual(decoded.accepted, baseReq);
    assert.equal(decoded.payload.transaction, result.transactionBase64);
  });

  it("includes the resource descriptor when given", async () => {
    const result = await build({ resource: { url: "https://api.example.com/weather" } });
    const decoded = decodeHeader<{ resource?: { url: string } }>(result.header);
    assert.equal(decoded.resource?.url, "https://api.example.com/weather");
  });
});

describe("buildSolanaV2Payment: refuses input a facilitator would refuse", () => {
  it("an asset that is not a valid base58 public key", async () => {
    await assert.rejects(build({ requirement: { ...baseReq, asset: "not-a-pubkey" } }));
  });

  for (const amount of ["0", "-5", "1.5", "1e3", " 7", "007", "", "18446744073709551616"]) {
    it(`amount ${JSON.stringify(amount)}`, async () => {
      await assert.rejects(build({ requirement: { ...baseReq, amount } }), RangeError);
    });
  }

  it("the largest u64 amount is accepted", async () => {
    await assert.doesNotReject(build({ requirement: { ...baseReq, amount: "18446744073709551615" } }));
  });

  for (const decimals of [-1, 256, 1.5, Number.NaN]) {
    it(`decimals ${decimals}`, async () => {
      await assert.rejects(build({ decimals }), RangeError);
    });
  }

  it("a compute unit limit outside what a transaction may request", async () => {
    await assert.rejects(build({ computeUnitLimit: 0 }), RangeError);
    await assert.rejects(build({ computeUnitLimit: 1_400_001 }), RangeError);
  });
});
