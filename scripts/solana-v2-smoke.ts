/**
 * Manual smoke test: runs the V2 Solana payment builder against a real
 * target over a real RPC connection. This is deliberately NOT part of
 * `npm test` — it needs network access and a funded devnet wallet, neither
 * of which is available in an automated/sandboxed run.
 *
 * Usage (bash). The key is read on your machine only; never paste it into a chat, a file you
 * share, or a report. Either point at a wallet file (a JSON array of 64 bytes, as solana-keygen
 * writes it), or put a base58 secret key in the environment:
 *   export SVM_KEYPAIR_FILE=~/Music/x402-all/wallets/buyer.json
 *   npx tsx scripts/solana-v2-smoke.ts http://localhost:4021/weather
 * Use a devnet-only test wallet.
 *
 * What it does, step by step, printing after each one:
 *   1. GET the target unpaid, parse the PAYMENT-REQUIRED header.
 *   2. Fetch a real recent blockhash, and the mint's decimals and token program, from devnet.
 *   3. Build and partially sign the three-instruction transfer with buildSolanaV2Payment.
 *   4. Resend with the PAYMENT-SIGNATURE header, parse PAYMENT-RESPONSE.
 *
 * It intentionally does not touch any attack logic — this script exists
 * only to find out whether the assumptions documented at the top of
 * src/merchant/scheme/solana-v2.ts hold against a real server, before
 * trusting the merchant attacks against one.
 */

import { readFileSync } from "node:fs";

import bs58 from "bs58";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";
import { getMint } from "@solana/spl-token";

import { buildSolanaV2Payment } from "../src/merchant/scheme/solana-v2.js";
import {
  PAYMENT_REQUIRED_HEADER,
  PAYMENT_RESPONSE_HEADER,
  PAYMENT_SIGNATURE_HEADER,
  parseChallenge,
  parseSettlement,
} from "../src/merchant/scheme/v2-transport.js";

const RPC_URL = process.env.SOLANA_RPC_URL ?? "https://api.devnet.solana.com";

function loadPayer(): Keypair {
  const file = process.env.SVM_KEYPAIR_FILE;
  if (file) {
    let bytes: unknown;
    try {
      bytes = JSON.parse(readFileSync(file, "utf8"));
    } catch {
      console.error(`cannot read SVM_KEYPAIR_FILE "${file}" as JSON`);
      process.exit(2);
    }
    if (!Array.isArray(bytes) || bytes.length !== 64 || !bytes.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      console.error("SVM_KEYPAIR_FILE must hold a JSON array of 64 bytes");
      process.exit(2);
    }
    return Keypair.fromSecretKey(Uint8Array.from(bytes as number[]));
  }
  const secret = process.env.SVM_PRIVATE_KEY;
  if (!secret) {
    console.error("set SVM_KEYPAIR_FILE (path to a wallet JSON file) or SVM_PRIVATE_KEY (base58) first");
    process.exit(2);
  }
  return Keypair.fromSecretKey(bs58.decode(secret));
}

async function main(): Promise<void> {
  const url = process.argv[2];
  if (!url) {
    console.error("usage: tsx scripts/solana-v2-smoke.ts <resource-url>");
    process.exit(2);
  }
  const payer = loadPayer();
  console.log(`payer: ${payer.publicKey.toBase58()}`);

  console.log(`\n[1] GET ${url} (unpaid)`);
  const first = await fetch(url);
  const firstBody = await first.text();
  console.log(`  status ${first.status}`);
  const challenge = parseChallenge(first.status, first.headers.get(PAYMENT_REQUIRED_HEADER), firstBody);
  if (!challenge.requirement) {
    console.error("  no usable PAYMENT-REQUIRED header found — stopping. Raw body:");
    console.error(" ", firstBody.slice(0, 500));
    process.exit(1);
  }
  console.log("  requirement:", challenge.requirement);

  console.log("\n[2] fetching a recent blockhash from", RPC_URL);
  const connection = new Connection(RPC_URL, "confirmed");
  const getBlockhash = () => connection.getLatestBlockhash("confirmed");
  const { blockhash } = await getBlockhash();
  console.log(`  blockhash: ${blockhash}`);

  // The requirement does not carry the mint's decimals or token program, so read them from the chain.
  const mintKey = new PublicKey(challenge.requirement.asset);
  const mintAccount = await connection.getAccountInfo(mintKey, "confirmed");
  if (!mintAccount) {
    console.error("  the asset mint does not exist on this cluster — stopping.");
    process.exit(1);
  }
  const tokenProgramId = mintAccount.owner;
  const { decimals } = await getMint(connection, mintKey, "confirmed", tokenProgramId);
  console.log(`  mint decimals: ${decimals}  token program: ${tokenProgramId.toBase58()}`);

  console.log("\n[3] building and signing the payment");
  const payment = await buildSolanaV2Payment({
    requirement: challenge.requirement,
    resource: challenge.resource,
    payer,
    getBlockhash,
    decimals,
    tokenProgramId,
  });
  console.log(`  feePayer: ${payment.feePayer}  fullySigned: ${payment.fullySigned}`);
  console.log(`  transaction (base64, first 80 chars): ${payment.transactionBase64.slice(0, 80)}...`);

  console.log(`\n[4] resending ${url} with PAYMENT-SIGNATURE`);
  const second = await fetch(url, { headers: { [PAYMENT_SIGNATURE_HEADER]: payment.header } });
  const secondBody = await second.text();
  console.log(`  status ${second.status}`);
  const settlement = parseSettlement(second.headers.get(PAYMENT_RESPONSE_HEADER));
  console.log("  settlement:", settlement ?? "(no PAYMENT-RESPONSE header)");
  console.log("  body:", secondBody.slice(0, 500));

  if (second.status >= 200 && second.status < 300) {
    console.log("\nSUCCESS: the resource was served for a real signed payment.");
  } else {
    console.log("\nNOT served. Check the settlement reason above — this may be a protocol");
    console.log("mismatch with this specific server, not necessarily a bug in the builder.");
  }
}

main().catch((err) => {
  console.error("\nFAILED:", err);
  process.exit(1);
});
