/**
 * Minimal real x402 seller on Solana devnet.
 *
 * Run:
 *   SELLER_ADDRESS="<your seller base58 address>" node server.mjs
 *
 * Then GET http://localhost:4021/weather unpaid -> 402, or with a valid
 * x402 payment -> 200. Used to test x402-gauntlet's merchant attacks and
 * the V2 Solana builder against a real (devnet) server.
 */

import { createHash } from "node:crypto";
import express from "express";
import { paymentMiddleware, x402ResourceServer } from "@x402/express";
import { ExactSvmScheme } from "@x402/svm/exact/server";
import { HTTPFacilitatorClient } from "@x402/core/server";

const SELLER_ADDRESS = process.env.SELLER_ADDRESS;
if (!SELLER_ADDRESS) {
  console.error("set SELLER_ADDRESS (your seller wallet's base58 public key) first");
  process.exit(1);
}

const PORT = Number(process.env.PORT ?? 4021);
// Solana devnet, CAIP-2 form.
const SVM_NETWORK = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
const FACILITATOR_URL = process.env.FACILITATOR_URL ?? "https://x402.org/facilitator";

const resourceServer = new x402ResourceServer(
  new HTTPFacilitatorClient({ url: FACILITATOR_URL }),
).register(SVM_NETWORK, new ExactSvmScheme());

const app = express();

/**
 * Replay ledger: one payment header buys one response, ever (while the entry lives).
 *
 * x402-gauntlet's merchant-race showed that without this, ten concurrent requests carrying the
 * SAME signed payment got five 200s while only one transfer landed on-chain. The check and the
 * record below are one synchronous step (no `await` between them), so concurrent copies cannot
 * both pass. It runs BEFORE the x402 middleware, so it also covers the window while the
 * facilitator is still verifying/settling.
 *
 * Trade-offs: an entry is never released, even if the facilitator fails (a failed settlement may
 * still have moved funds), so a client that retries must sign a new payment. Memory is per
 * process: with several replicas, use a shared store with an atomic set-if-absent instead.
 */
const SEEN_TTL_MS = 10 * 60 * 1000;
const seenPayments = new Map(); // sha256(header) -> expiry (ms)
app.use((req, res, next) => {
  const header = req.headers["payment-signature"] ?? req.headers["x-payment"];
  if (typeof header !== "string") return next(); // unpaid request: the middleware answers 402
  const now = Date.now();
  for (const [key, expiresAt] of seenPayments) if (expiresAt <= now) seenPayments.delete(key);
  const key = createHash("sha256").update(header).digest("hex");
  if (seenPayments.has(key)) {
    res.status(409).json({ error: "payment-already-used" });
    return;
  }
  seenPayments.set(key, now + SEEN_TTL_MS);
  next();
});

app.use(
  paymentMiddleware(
    {
      "GET /weather": {
        accepts: [
          {
            scheme: "exact",
            price: "$0.001",
            network: SVM_NETWORK,
            payTo: SELLER_ADDRESS,
          },
        ],
        description: "Sandbox weather report",
        mimeType: "application/json",
      },
    },
    resourceServer,
  ),
);

app.get("/weather", (_req, res) => {
  res.json({ report: { weather: "sunny", tempC: 24 } });
});

app.listen(PORT, () => {
  console.log(`seller listening on http://localhost:${PORT}`);
  console.log(`paid resource: GET /weather, payTo = ${SELLER_ADDRESS}`);
  console.log(`facilitator: ${FACILITATOR_URL}`);
});
