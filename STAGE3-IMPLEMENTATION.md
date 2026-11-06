# Stage 3 — V2 local merchant fixture and envelope forge

## Added

- `src/merchant/scheme/forge-v2.ts`: local-test adapter that changes the V2 envelope's `accepted` requirement for underpay, zero-amount, wrong-asset, and wrong-network cases.
- `fixtures/vulnerable-server-v2/server.ts`: loopback-only HTTP fixture that emits `PAYMENT-REQUIRED`, accepts `PAYMENT-SIGNATURE`, and emits `PAYMENT-RESPONSE`.
- `test/forge-v2.test.ts`: tests the challenge, valid local flow, individual validation flaws, replay, race, and serving before settlement.
- `src/merchant/scheme/v2-scheme.ts`: uses the forge adapter by default for `buildForged`; an explicitly injected custom builder still takes precedence.

## Local-only safety boundary

The fixture binds to `127.0.0.1` on an ephemeral port and never contacts an RPC endpoint or submits a Solana transaction. Its `transaction` field is only checked for envelope presence. Settlement is simulated in memory.

**Important limitation:** `forge-v2.ts` mutates the V2 envelope's `accepted` fields but leaves the serialized Solana transaction unchanged. These tests measure whether a local merchant binds the envelope to its expected requirement; they do not create a chain-valid underpayment transaction, validate Ed25519 signatures, parse `TransferChecked`, or prove facilitator acceptance. Do not describe these results as on-chain security findings.

The `?settlement=fail` query parameter is a fixture-only switch for exercising `serve-before-settle`; it is not an x402 protocol feature.

## Flaws

- `replay`: permits a previously used payment header again.
- `underpay`: skips the expected-amount comparison on the accepted envelope.
- `asset`: skips the expected-asset comparison.
- `network`: skips the expected-network comparison.
- `race`: introduces an asynchronous gap between duplicate checking and recording.
- `serve-before-settle`: serves the resource when the simulated settlement result is unsuccessful.

## Verification

Run from the project root:

```bash
npm ci
npx tsc -p tsconfig.json --noEmit
npm test
```

This build environment did not complete `npm ci` (timeout), so TypeScript and the test suite were not verified here. The previous Stage 2 result of 192 passing tests was confirmed by the user on their machine. Verify this stage locally before treating it as accepted.

## Fix after first user run (198/199)

`V2 fixture exposes the check-record race only when race flaw is enabled` failed with `1 !== 10`. Cause: the race gap was a single `setImmediate` (one event-loop turn), shorter than the spread of arrival times of 10 concurrent connections, so the first request often finished recording before the others were read. Fix: the gap is now `setTimeout(25)` (same as the V1 fixture), and the test asserts "more than one served" for the racy server (exactly one for the fixed server) instead of exactly 10. Checked: 20/20 repeats and 10/10 under CPU load pass; the old `setImmediate` gap fails the new test 5/5.
