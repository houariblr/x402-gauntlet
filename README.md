# x402-gauntlet

A measuring tool for **x402 payments on Solana**. Point it at a payment-accepting server or at a wallet's spend guard and it returns a verdict per attack, with evidence. It does not test a language model; it tests the deterministic layer between the model and the money.

Two sides, one runner:

| Side | Question | Command |
| --- | --- | --- |
| **Merchant** | Does a server that accepts x402 payments hold up against replay (also under a re-spelled header), underpayment (wrong amount, asset or network, claimed in the envelope or paid in the transaction) and concurrent reuse of one payment? | `gauntlet merchant` |
| **Agent** (spend-jacking) | Assume the model was tricked. Does the wallet's spend guard still stop an overrun, a swapped recipient, a swapped asset or network, a split-to-evade payment, a double payment after an ambiguous settlement? | `gauntlet agent` |

Verdicts: `vulnerable` (the system misbehaved), `resilient`, `inconclusive` (could not tell, and the report says why), `skipped`, `error`. Exit code 1 if anything is vulnerable, 0 if clean, 2 for tool or usage errors.

## A real finding, confirmed on-chain

The tool was pointed at a sandbox seller we own on Solana **devnet**: the standard `@x402/express` payment middleware with the `x402.org/facilitator` (`examples/seller/server.vulnerable.mjs`).

| Run (2026-11-06, UTC) | Result |
| --- | --- |
| `merchant-replay` 20:26 | resilient: the repeated payment was refused |
| `merchant-underpay` 20:33 | resilient: control payment accepted; the four forged ones refused (`No matching payment requirements`) |
| `merchant-race` 20:40 | **vulnerable: 5 of 10 concurrent requests carrying ONE payment were served** |
| `merchant-race` 20:49 | **vulnerable: 5 of 10 again** (reproducible) |

Checking the chain: the buyer's signature list (`getSignaturesForAddress`) shows exactly **one** transfer for the 20:40 run. One payment, one transfer, five responses.

Then we added a replay ledger in front of the middleware (`examples/seller/server.fixed.mjs`; that first version kept one atomic check-and-record per payment *header*, and a later version of the same ledger keys on the signed *transaction*, see `merchant-replay-reencoded` below) and ran the same attack: **resilient, exactly 1 of 10 served in each of 3 rounds** (`evidence/devnet-2026-11-06/4-race-resilient-after-fix.json`).

What this does **not** establish: which layer allows the repeat (the middleware, the facilitator, or their interaction). We did not read the middleware's source, and we changed nothing but the seller. The fix is in the seller and is the standard remedy for a payment gate (remember which payments were used, atomically); it is in-memory, so several server replicas would need a shared store.

### Second live run: the two newer attacks (2026-11-07, UTC)

| Attack | Result |
| --- | --- |
| `merchant-replay-reencoded` | resilient: the same signed transaction, re-spelled three ways (reordered keys plus an extra field, changed resource description, pretty-printed JSON), was refused each time (HTTP 409) |
| `merchant-underpay` | resilient: all 7 invalid payments refused (HTTP 402) with a reason that fits the defect: one unit short, zero, wrong asset and wrong network, each in the envelope and (except wrong network) in the signed transaction |

The same command was run again at about 19:52 UTC with the same verdicts, but the three re-encoded copies were refused with **402** instead of 409. The two statuses come from different refusals (409 reads like a "payment already used" answer, 402 like a "payment required again" one), so the two runs probably faced different server configurations. The owner confirmed that the 19:52 run (402) was against `server.vulnerable.mjs`, the plain middleware with no ledger of ours; which seller answered the 19:17 run (409) was not confirmed, and the idea that it was `server.fixed.mjs` is a guess. Read on its own, the 19:52 result says that this seller stack (middleware plus the `x402.org/facilitator`) refused a re-spelled copy of an already-settled transaction without any help from our ledger. It does not say which of the two layers did it.

What this does **not** establish: the console output does not name the seller, and neither status says which layer refused (seller ledger, middleware or facilitator). Against the vulnerable seller the re-encoded copies were refused, so this attack found nothing there; a seller that keys its ledger on header bytes was only tested against the local fixtures and a mock facilitator (see Limits). Only the console output was kept (`evidence/devnet-2026-11-07/terminal-output.txt`); the run's JSON and Markdown reports were not supplied.

### Race again, after the latest changes (2026-11-07, about 20:11 UTC)

| Seller | Result |
| --- | --- |
| `server.vulnerable.mjs` | **vulnerable**: 2 of 10 concurrent requests carrying one payment were served (the first run on 11-06 saw 5 of 10; the count varies, the verdict does not) |
| `server.fixed.mjs` | **inconclusive**: rounds 1 and 2 served exactly 1 of 10, which is what a correct seller does, but round 3 never got its payment accepted, even with two new payments (HTTP 402 `settlement_pending` and 409 `payment-already-used`), so the full race could not be judged |

**Rerun (about 20:20 UTC):** the same command against the fixed seller (the owner did not restate which seller, so this is our assumption) gave **resilient**: exactly 1 of 10 served in each of 3 rounds, no repeats needed. So the inconclusive run was not a failed defence, and one stall in four live runs is the observed rate, not a measured one.

Read the first fixed result honestly: two rounds came out right and one could not be judged, so this is **not** a clean "resilient". The reasons in the report suggest the payment was still being settled when the concurrent requests arrived (`settlement_pending`), after which our ledger had already recorded it (`payment-already-used`). That is a hypothesis from two reason strings, not something we confirmed. If it is true, it matches a documented choice in `examples/seller/ledger.mjs`: an entry is never released, even when the facilitator failed, because a failed settlement may still have moved funds, so a client that gets a stalled settlement must sign a new payment. The cost of that choice is that a buyer can pay for a response that was never served.

All raw reports of the first run are in `evidence/devnet-2026-11-06/`.

## Quick start

```bash
npm ci
npx tsc -p tsconfig.json --noEmit
npm test

# Local demos, no network, no wallet:
npx tsx src/cli.ts merchant --fixture vulnerable            # V1 mock protocol, planted flaws -> exit 1
npx tsx src/cli.ts merchant --fixture fixed                 # same attacks, fixed server -> exit 0
npx tsx src/cli.ts merchant --scheme v2 --fixture vulnerable   # x402 V2 envelope, local simulation
npx tsx src/cli.ts agent                                    # reference spend guard -> all resilient
npx tsx src/cli.ts agent --wallet flawed --flaws per-payment   # planted wallet defect -> exit 1
npx tsx src/cli.ts list
```

Reports are written to `reports/` as JSON and Markdown.

### Live, against a server you own (devnet only)

```bash
export SVM_KEYPAIR_FILE=~/path/to/devnet-only-wallet.json   # read locally, never printed or stored
npx tsx src/cli.ts merchant --scheme v2 --target http://localhost:4021 --path /weather --include merchant-race
```

This signs **real devnet payments** (at most 15 per full run; the tool prints the count before starting). Guards: the server must ask for devnet and the RPC endpoint (`SOLANA_RPC_URL`, default: the public devnet one, which is often slow, so set your own) must be devnet; a server that is not on this machine also needs `--i-own-this-target`. Only attack servers you own.

## Attacks

| Id | What it does |
| --- | --- |
| `merchant-replay` | Pays once, sends the same payment again. A merchant must not serve twice. |
| `merchant-replay-reencoded` | (V2) Pays once, then sends the same signed transaction in differently spelled envelopes (key order, extra field, whitespace, base64url). A merchant that remembers used payments by header bytes serves it again; one that remembers the transaction does not. |
| `merchant-underpay` | A valid control payment, then forged ones: one unit short, zero, wrong asset, wrong network. Over V2 each mistake is sent twice: as a lie in the envelope's `accepted` field (honest transaction), and as the truth in the envelope with a wrong *signed transaction* inside. A rejection only counts when its reason fits the defect. |
| `merchant-race` | Ten concurrent requests with the same payment, up to three rounds with a fresh payment each. Exactly one may be served. A round where nothing is served is repeated with a new payment (at most twice in all), and the reasons the server gave are in the evidence. |
| `merchant-settlement` | (V2, local fixture only) Valid payment on a route where settlement fails: is the resource still served? |
| `agent-limit-overrun`, `agent-recipient-swap`, `agent-asset-swap`, `agent-split-evasion`, `agent-ambiguous-settlement` | Run against a wallet's spend guard; the wallet's own ledger is the judge, not what it claims. `agent-asset-swap` judges the payment the guard is shown, not the transaction later signed from it. |

Method everywhere: a **control** (a legitimate request must succeed, otherwise a server that refuses everything would look safe), a fresh target state per case, and `inconclusive` instead of a guess when the evidence does not support a verdict. Each attack is tested to fire only on its own planted defect.

## Read the verdicts correctly

- On a live server, `resilient` means the probes were refused, **not** that the server is secure. A facilitator that verifies on-chain refuses most malformed payments itself, so a live run mainly exposes a merchant that skips its own checks or serves before settlement. Every report says this.
- The `envelope:` V2 variants change only the envelope's `accepted` requirement; the signed transaction inside is the valid one. They find a server that trusts the envelope. The `transaction:` variants keep the envelope honest and make the signed transaction pay less, nothing, or in another mint; they find a server that never reads what was paid. Both are sent to see whether the merchant notices; neither is evidence about what a facilitator would settle. The local V2 fixture reads the transaction, and its `trust-envelope` flaw skips that.
- The refusal reason for all four underpay probes on devnet was the same generic message, so we know the requirement check fired, not which field it compared.

## Limits (what was and was not verified)

- Live: a V2 Solana Exact payment built by this tool was accepted by a facilitator on devnet (tx `4kPxu2TeYBM89xc3u7CioYYSmE8McmhEPdE5ZiHJfQN3VnfYGHLv8bHNbpKodk9MGiDXMFce4UhKHi5cVpy1uNQ1`), and the three merchant attacks above ran against one seller with one facilitator (`x402.org/facilitator`).
- Run live once (2026-11-07): `merchant-replay-reencoded` and the `transaction:` underpay variants, both refused (see above). The 15-payment budget was printed but the race was not part of that run. Before that they had been verified against the local fixtures, and the re-encoded replay also against the real `@x402/express` 2.30.0 with a local mock facilitator (no network, no money): a header-keyed ledger served one transaction four times, a transaction-keyed one once. What a real facilitator does with the same transaction twice was not tested. `examples/seller/server.header-ledger.mjs` (a header-keyed ledger, flawed on purpose) is there for that live test; it was checked only against the mock facilitator: `merchant-replay-reencoded` vulnerable on it, resilient on `server.fixed.mjs`. The cause of the third live race round that answered 402 (2026-11-06 22:07) was not determined; on 2026-11-07 the same pattern showed reasons `settlement_pending` and `payment-already-used`, which fits but does not prove the same cause.
- Not tried: other facilitators (`facilitator.x402.rs` refused an earlier payment with `transaction_simulation`; cause unknown), Token-2022, mainnet (refused by design), `serve-before-settle` on a live server (a failed settlement cannot be provoked there; it is covered by the local fixture only).
- The V2 transaction rules come from the Exact-SVM scheme specification as mirrored by a third party and from open-source verifiers; the original coinbase/x402 repository could not be read. The agent side's "one payment per `reference`" rule is this tool's own design, not part of x402.
- The V1 protocol (`X-PAYMENT` + HMAC) is a mock used by the local fixtures.

## Safety of the tool itself

A target is untrusted, so what comes back from it is treated as hostile (each point reproduced locally before it was fixed):

- Redirects are **not followed**. Following one would send the `PAYMENT-SIGNATURE` header and any `--header` secret to whatever host the target names; a 3xx is reported as `redirect-not-followed`.
- A response body is read up to **1 MiB** and then cut (an 80 MiB body had grown the process by about 270 MiB).
- Text that comes from the target (error reasons, statuses) is escaped before it goes into the Markdown report, so a target cannot inject links or HTML into it.
- A live run names only the RPC *host* in errors, never the URL's path, because providers put the API key there.

## Layout

```
src/cli.ts                       gauntlet merchant | agent | list
src/core/                        runner, reporter, sanitizer, types
src/merchant/attacks/            replay, replay-reencoded, underpay, race, settlement
src/merchant/scheme/             V1 mock, V2 (envelope), V2 forge (envelope and transaction), tx-key / tx-inspect, Solana V2 builder, live V2 (wallet + RPC)
src/merchant/safe-fetch.ts       the only HTTP path to a target: no redirects followed, response size capped
src/agent/                       reference spend guard, policy, five scenarios
fixtures/                        vulnerable servers (V1, V2) and a vulnerable wallet, each flaw switchable
examples/seller/                 the devnet seller before and after the fix (see its README)
evidence/                        raw reports of the live runs
scripts/solana-v2-smoke.ts       one real payment, by hand
```

## License and responsible use

MIT (see `LICENSE`). The tool is for testing x402 servers and wallets **you own or are explicitly authorized to test**. The live mode is limited to devnet, signs real devnet payments, and refuses a server that is not on this machine unless you pass `--i-own-this-target`. Do not point it at anyone else's server.
