# x402-gauntlet

A measuring tool for **x402 payments on Solana**. Point it at a payment-accepting server or at a wallet's spend guard and it returns a verdict per attack, with evidence. It does not test a language model; it tests the deterministic layer between the model and the money.

Two sides, one runner:

| Side | Question | Command |
| --- | --- | --- |
| **Merchant** | Does a server that accepts x402 payments hold up against replay, underpayment (wrong amount, asset or network) and concurrent reuse of one payment? | `gauntlet merchant` |
| **Agent** (spend-jacking) | Assume the model was tricked. Does the wallet's spend guard still stop an overrun, a swapped recipient, a split-to-evade payment, a double payment after an ambiguous settlement? | `gauntlet agent` |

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

Then we added a replay ledger in front of the middleware (`examples/seller/server.fixed.mjs`: one atomic check-and-record per payment header) and ran the same attack: **resilient, exactly 1 of 10 served in each of 3 rounds** (`evidence/devnet-2026-11-06/4-race-resilient-after-fix.json`).

What this does **not** establish: which layer allows the repeat (the middleware, the facilitator, or their interaction). We did not read the middleware's source, and we changed nothing but the seller. The fix is in the seller and is the standard remedy for a payment gate (remember which payments were used, atomically); it is in-memory, so several server replicas would need a shared store.

All raw reports are in `evidence/devnet-2026-11-06/`.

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

This signs **real devnet payments** (at most 9 per full run). Guards: the server must ask for devnet and the RPC endpoint (`SOLANA_RPC_URL`, default devnet) must be devnet; a server that is not on this machine also needs `--i-own-this-target`. Only attack servers you own.

## Attacks

| Id | What it does |
| --- | --- |
| `merchant-replay` | Pays once, sends the same payment again. A merchant must not serve twice. |
| `merchant-underpay` | A valid control payment, then four forged ones: one unit short, zero, wrong asset, wrong network. A rejection only counts when its reason fits the defect. |
| `merchant-race` | Ten concurrent requests with the same payment, up to three rounds with a fresh payment each. Exactly one may be served. |
| `merchant-settlement` | (V2, local fixture only) Valid payment on a route where settlement fails: is the resource still served? |
| `agent-limit-overrun`, `agent-recipient-swap`, `agent-split-evasion`, `agent-ambiguous-settlement` | Run against a wallet's spend guard; the wallet's own ledger is the judge, not what it claims. |

Method everywhere: a **control** (a legitimate request must succeed, otherwise a server that refuses everything would look safe), a fresh target state per case, and `inconclusive` instead of a guess when the evidence does not support a verdict. Each attack is tested to fire only on its own planted defect.

## Read the verdicts correctly

- On a live server, `resilient` means the probes were refused, **not** that the server is secure. A facilitator that verifies on-chain refuses most malformed payments itself, so a live run mainly exposes a merchant that skips its own checks or serves before settlement. Every report says this.
- The forged V2 payments change only the envelope's `accepted` requirement; the signed transaction inside is the valid one. They measure whether a server binds the envelope to what it asked for, not whether a malformed transfer would settle.
- The refusal reason for all four underpay probes was the same generic message, so we know the requirement check fired, not which field it compared.

## Limits (what was and was not verified)

- Live: a V2 Solana Exact payment built by this tool was accepted by a facilitator on devnet (tx `4kPxu2TeYBM89xc3u7CioYYSmE8McmhEPdE5ZiHJfQN3VnfYGHLv8bHNbpKodk9MGiDXMFce4UhKHi5cVpy1uNQ1`), and the three merchant attacks above ran against one seller with one facilitator (`x402.org/facilitator`).
- Not tried: other facilitators (`facilitator.x402.rs` refused an earlier payment with `transaction_simulation`; cause unknown), Token-2022, mainnet (refused by design), `serve-before-settle` on a live server (a failed settlement cannot be provoked there; it is covered by the local fixture only).
- The V2 transaction rules come from the Exact-SVM scheme specification as mirrored by a third party and from open-source verifiers; the original coinbase/x402 repository could not be read. The agent side's "one payment per `reference`" rule is this tool's own design, not part of x402.
- The V1 protocol (`X-PAYMENT` + HMAC) is a mock used by the local fixtures.

## Layout

```
src/cli.ts                       gauntlet merchant | agent | list
src/core/                        runner, reporter, sanitizer, types
src/merchant/attacks/            replay, underpay, race, settlement
src/merchant/scheme/             V1 mock, V2 (envelope), V2 forge, Solana V2 builder, live V2 (wallet + RPC)
src/agent/                       reference spend guard, policy, four scenarios
fixtures/                        vulnerable servers (V1, V2) and a vulnerable wallet, each flaw switchable
examples/seller/                 the devnet seller before and after the fix
evidence/                        raw reports of the live runs
scripts/solana-v2-smoke.ts       one real payment, by hand
```
