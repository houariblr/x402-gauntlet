# x402-gauntlet report: localhost:4021

- Target: `http://localhost:4021/weather`
- Network: solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1
- Run: `84d39617-a4c8-4b13-b130-9a1d131e2d0b` (tool v0.1.0)
- Started: 2026-11-06T20:26:03.466Z
- Finished: 2026-11-06T20:26:07.103Z

## How to read this report

- Live run against a server the operator owns, on Solana devnet. Every payment sent, valid or forged, carries a real signed transfer and may settle on devnet.
- Forged payments change only the envelope's `accepted` requirement; the signed transaction inside is the valid one. A merchant or facilitator that checks the transaction instead of the envelope will correctly refuse them.
- `resilient` means the server refused these probes, not that it is secure. A facilitator that verifies on-chain refuses most malformed payments by itself, so a live run mainly exposes a merchant that skips its own checks or serves before settlement.
- `merchant-settlement` was not run: a failed settlement cannot be provoked on a live server.
- Payments are made distinct by varying the compute unit limit (20000, 20001, ...). That this is accepted by the facilitator in use has not been verified.

## Summary

| Vulnerable | Resilient | Inconclusive | Skipped | Error | Total |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 0 | 0 | 0 | 1 |

## Results

| Attack | Severity | Verdict | Summary | ms |
| --- | --- | --- | --- | ---: |
| `merchant-replay` | critical | **resilient** | replayed payment was rejected (status 402) | 3635 |
