# Sandbox seller (Solana devnet)

A real x402 seller on **devnet**, in two versions, so you can run x402-gauntlet against a server you own and see a defect disappear after the fix:

| File | What it is |
| --- | --- |
| `server.vulnerable.mjs` | the standard `@x402/express` payment middleware and nothing else |
| `server.fixed.mjs` | the same, with a replay ledger in front (`ledger.mjs`): one signed payment buys one response |
| `server.header-ledger.mjs` | **deliberately flawed**: the same ledger, but keyed on the header's bytes instead of the signed transaction. It exists so `merchant-replay-reencoded` has something to find |

All three serve `GET /weather` for 0.001 of the test token. Nothing here touches mainnet.

## Before you start

- Node 20 or newer.
- A seller address: any Solana public key you own (the money is test money). The seller only needs the public key, never the private key.
- For the attack run you also need a devnet wallet file and some devnet test tokens. Keep that wallet separate from any real one. The key stays on your machine and is never printed or written into a report.

## Steps

1. Install the seller's own dependencies (separate from the tool's):

   ```bash
   cd examples/seller
   npm install
   ```

2. Start the fixed seller, with your public key as the recipient:

   ```bash
   SELLER_ADDRESS="<your base58 public key>" npm run start:fixed
   ```

   For the version without the ledger, use `npm run start:vulnerable` instead.

3. In another terminal, from the project root, run the attacks against it. This needs a wallet file and an RPC endpoint on devnet:

   ```bash
   export SVM_KEYPAIR_FILE=/path/to/devnet-wallet.json
   export SOLANA_RPC_URL="<a devnet RPC endpoint you can reach>"
   npx tsx src/cli.ts merchant --scheme v2 --target http://localhost:4021 --path /weather --verbose
   ```

   A live run signs real devnet payments: at most 15 (the tool prints the count before it starts). It paces itself to stay under RPC rate limits, so it takes a few minutes. Use `--include merchant-replay-reencoded` (or another attack id) to run one attack.

## What to expect

- Against `server.vulnerable.mjs`, the concurrent-request attack (`merchant-race`) found the seller serving 5 of 10 requests that carried one payment, in two devnet runs; the plain replay was refused (see `evidence/devnet-2026-11-06/`). `merchant-replay-reencoded` and the transaction-level underpay variants were added later and have **not** been run against a live devnet seller.
- Against `server.fixed.mjs`: on devnet, the earlier version of this ledger (keyed on the header's bytes) made the race attack resilient. The current version keys on the signed transaction, so respelling the header (`merchant-replay-reencoded`) does not get a second response; that was checked locally against the real middleware with a mock facilitator, not on devnet.
- Against `server.header-ledger.mjs` (`npm run start:header-ledger`): with the real `@x402/express` and a mock facilitator on this machine, `merchant-replay-reencoded` reports **vulnerable** (one signed transaction was settled 4 times) and the same run against `server.fixed.mjs` reports **resilient** (1 settlement). That used `@x402/core` 2.33.0, the newest at install time. On devnet the result depends on the layers behind the ledger: a facilitator that refuses an already-settled transaction makes the live run say `resilient`, because something else caught the copy. That reading is about the stack, not about the ledger, and a live run against this server has **not** been done.
- A run can end `inconclusive` instead: for example when the facilitator refuses a payment for a reason of the moment. The report then names the reason the server gave. Run it again; do not read `inconclusive` as a pass.

## What is and is not established

- The package versions in `package.json` are the newest at the time of writing. They are **not** necessarily the versions used for the devnet evidence, so a new install may behave differently from that run.
- The re-encoded replay result was also reproduced against the real `@x402/express` with a mock facilitator on this machine, with no network and no money. That shows what the seller does with respelled headers; it does not show what a real facilitator would do with the same transaction twice, which was not tested.
- The ledger is in memory and per process. With several replicas, use an atomic set-if-absent in a shared store. It never releases an entry, even when settlement failed, because a failed settlement may still have moved funds: a client that retries must sign a new payment.
- This is a sandbox example, not a production seller.
