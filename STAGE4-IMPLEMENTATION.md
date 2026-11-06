# Stage 4 — merchant attacks over V1 or V2

## What changed

- `src/core/types.ts`: `AttackContext.scheme?` (how payments are built and sent) and `Target.failSettlementPath?`.
- `src/core/runner.ts`: `RunOptions.scheme` is passed to every attack's context.
- `src/merchant/attacks/{replay,underpay,race}.ts`: take the scheme from the context instead of importing `client.ts`. With no scheme in the context they use V1, so code written before schemes keep working. Evidence key `nonce` is now `reference` (V1: the nonce; V2: a SHA-256 digest, never the transaction).
- `src/merchant/attacks/settlement.ts` (new, `merchant-settlement`): sends a valid payment on a route where settlement is known to fail and checks whether the resource is still served. Without it nothing could detect `serve-before-settle`. Skipped when the target has no `failSettlementPath` or the server reports no settlement result.
- `src/merchant/scheme/v2-scheme.ts`: `buildForged` now defaults to `forge-v2.ts` (the Stage 3 note said so, but the code still threw "not configured"). An injected builder still takes precedence.
- `src/cli.ts`: `gauntlet merchant --scheme v1|v2`. `v2` starts the local V2 fixture and signs with a throwaway key; no RPC, no network. Attacks tagged `settlement` run only with v2.
- `fixtures/vulnerable-server-v2/server.ts`: exports `V2_FIXTURE_FLAWS`.

## Live devnet mode (added after the first Stage 4 run)

`gauntlet merchant --scheme v2 --target <url>` signs real devnet payments with the wallet file named by `SVM_KEYPAIR_FILE` (read locally, never printed or written). `SOLANA_RPC_URL` defaults to devnet. Gates, all exit 2:

- the server must answer 402 with a V2 requirement;
- its network must be devnet, and the RPC endpoint's genesis hash must be devnet's (a mainnet RPC cannot sign a "devnet" payment);
- a host other than this machine needs `--i-own-this-target`;
- `--flaws` is for fixtures only.

At most 9 real payments of the requirement's amount: replay 1, underpay 1 control + 4 forged (each forged envelope carries the valid transaction, which a careless merchant could settle), race up to 3 rounds. The settlement attack is dropped (settlement cannot be provoked on a live server). Payments are at least 1.5 s apart (RPC rate limits). Two payments from the same real blockhash would be byte-identical and look like a replay, so each payment gets a different compute unit limit (20000, 20001, ...); the first uses the value proven on devnet.

Reports now carry `notes` ("How to read this report" in Markdown) saying what a V2 verdict does not prove. `merchant-underpay` also reads the rejection reason from the `PAYMENT-RESPONSE` header when the body has none.

New files: `src/merchant/scheme/v2-live.ts`, `test/v2-live.test.ts` (fake chain, no RPC).

### Not verified for live mode

Written where no Solana library or network was available: it was type-checked with the Solana packages stubbed as `any`, and the tests that do not load Solana pass (186), but nothing that imports `@solana/*` was run. Run `npm ci`, `tsc` and `npm test` locally first. Never run against a live server: that the facilitator accepts a changed compute unit limit; that rejection reasons from a real server match the attribution patterns (if not, `merchant-underpay` reports inconclusive, not resilient).

## What the V2 results mean

The forged V2 payments change only the envelope's `accepted` requirement; the transaction inside is the valid one (see `STAGE3-IMPLEMENTATION.md`). The matrix therefore measures whether a merchant binds the envelope to what it asked for, against a fixture that never parses the transaction or touches a chain. It is not an on-chain finding and says nothing about any real facilitator.

## Tests

`test/merchant-v2-matrix.test.ts` runs all four attacks over V2 against the fixture with each flaw alone, none, and all: each attack fires only on its own defect, `serve-before-settle` fires only the settlement attack. `test/cli-merchant-v2.test.ts` covers the CLI. Stale tests were updated: V1 matrix (settlement is skipped there), `list`, and the V2 forge test.

## Verified

In a clean unzip: `npm ci`, `npx tsc -p tsconfig.json --noEmit` (clean), `npm test` (231 pass, 0 fail). Mutation checks (disable `serve-before-settle` in the fixture, make an attack ignore the scheme, make the settlement attack never flag a 2xx, remove the race gap) each made the matrix fail; 8 repeated runs of the V2 matrix were stable.

## Not verified

Any V2 attack against a live server or facilitator.

## After the first live runs (2026-11-06)

- `merchant-race` found a real flaw in the sandbox seller (5 of 10 concurrent requests served for one payment; one transfer on-chain). With a replay ledger in front of the middleware it is resilient (see `README.md`, `examples/seller/`, `evidence/`).
- `merchant-underpay`: the x402 middleware refuses every changed envelope with "No matching payment requirements"; that message now counts as the expected defect.
- Setup errors of a live run print their real cause (`ECONNREFUSED`...) and no usage text; the report note about the compute unit limit now says the run itself shows whether the facilitator accepts it.
