# Stage 2 — Solana V2 PaymentScheme adapter

## What changed

- `src/merchant/scheme/payment-scheme.ts`: `buildValid` and `buildForged` now return Promises. This is required because Solana V2 transaction construction obtains a blockhash asynchronously.
- `src/merchant/scheme/v1-scheme.ts`: implements the async interface while retaining the existing V1 mock-HMAC implementation.
- `src/merchant/scheme/v2-scheme.ts`: new adapter connecting the shared merchant interface to `fetchChallengeV2`, `sendPaymentV2`, and `buildSolanaV2Payment`.
- `test/payment-scheme.test.ts`: updated for async V1 methods.
- `test/v2-scheme.test.ts`: tests local V2 transaction construction with an injected signer and deterministic blockhash provider.

## Safety and credential handling

The V2 adapter does not read key files, environment variables, or call an RPC endpoint itself. The caller must explicitly inject a signer and a blockhash provider. No private key is logged or included in the diagnostic reference; the reference is a SHA-256 digest of the serialized transaction.

## Deliberately not implemented yet

- `forge-v2.ts` and malformed Solana transaction construction are reserved for the next stage. Until that adapter is injected, `buildForged` fails closed with a clear error.
- CLI `--scheme v1|v2` wiring is not included in this stage.
- No local V2 vulnerable server is included yet.
- No live network transaction was sent.

## Verification status in this build environment

The source and tests were added, but verification could not be completed in this environment: `npm ci` timed out, `@types/node` was unavailable, and `tsx` was not installed. Do not interpret this archive as a verified test pass. On the development machine, run:

```bash
npm ci
npx tsc -p tsconfig.json --noEmit
npm test
```

The previous 188-test baseline was confirmed by the user on their machine before this stage. The new stage must be verified locally before it is treated as accepted.
