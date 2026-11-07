/**
 * Minimal real x402 seller on Solana devnet.
 *
 * Run:
 *   SELLER_ADDRESS="<your seller base58 address>" node server.fixed.mjs   (see README.md)
 *
 * Then GET http://localhost:4021/weather unpaid -> 402, or with a valid
 * x402 payment -> 200. Used to test x402-gauntlet's merchant attacks and
 * the V2 Solana builder against a real (devnet) server.
 */

import express from "express";
import { createPaymentLedger, paymentLedgerMiddleware } from "./ledger.mjs";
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
 * Replay ledger (ledger.mjs): one signed transaction buys one response, ever (while the entry lives).
 *
 * It runs BEFORE the x402 middleware, so it also covers the window while the facilitator is still
 * verifying and settling. History, from x402-gauntlet's own findings:
 *   - without it, ten concurrent requests with the SAME signed payment got five 200s on devnet while
 *     one transfer landed (`merchant-race`);
 *   - a first version keyed on the header bytes stopped identical copies but not the same transaction in
 *     a re-spelled envelope (`merchant-replay-reencoded`), so the key is the transaction itself;
 *   - the first version also kept every header it saw, garbage included, in an unbounded map swept in full
 *     on every request. This one is bounded and cheap, and refuses malformed headers up front.
 */
const ledger = createPaymentLedger();
app.use(paymentLedgerMiddleware(ledger));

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
