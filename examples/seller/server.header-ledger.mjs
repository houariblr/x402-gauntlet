/**
 * Real x402 seller on Solana devnet whose replay ledger keys on the header bytes (a known flaw, see below).
 *
 * Run:
 *   SELLER_ADDRESS="<your seller base58 address>" node server.header-ledger.mjs   (see README.md)
 *
 * Then GET http://localhost:4021/weather unpaid -> 402, or with a valid
 * x402 payment -> 200. Used to test x402-gauntlet's merchant attacks and
 * the V2 Solana builder against a real (devnet) server.
 */

import express from "express";
import { createHash } from "node:crypto";
import { createPaymentLedger } from "./ledger.mjs";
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
 * DELIBERATELY FLAWED, for testing x402-gauntlet only. Never run this where real money is at stake.
 *
 * This is server.fixed.mjs with ONE change: the ledger remembers a payment by the bytes of the
 * PAYMENT-SIGNATURE header instead of by the signed transaction inside it. Everything else is the same
 * (atomic, bounded, refuses missing headers). So an identical copy gets a 409, but the same signed
 * transaction in a differently spelled envelope (other key order, an extra field, whitespace, base64url)
 * is a "new" payment to this ledger and is passed on to the x402 middleware.
 *
 * Whether that earns a second response then depends on the layers behind it: the middleware and the
 * facilitator may refuse a transaction they already settled. `merchant-replay-reencoded` measures exactly
 * that, and a live run reports `resilient` when something behind this ledger refuses the copy. Read such a
 * result as "another layer caught it", not as "this ledger is sound".
 */
const ledger = createPaymentLedger();
app.use((req, res, next) => {
  const header = req.headers["payment-signature"];
  if (header === undefined) return next(); // unpaid: the x402 middleware answers 402
  if (typeof header !== "string") {
    res.status(400).json({ error: "malformed-payment-header" });
    return;
  }
  const verdict = ledger.claim(createHash("sha256").update(header).digest("hex")); // the flaw: header bytes
  if (verdict === "duplicate") {
    res.status(409).json({ error: "payment-already-used" });
    return;
  }
  if (verdict === "full") {
    res.set("retry-after", "60").status(503).json({ error: "ledger-full" });
    return;
  }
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
