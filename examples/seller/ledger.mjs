/**
 * Replay ledger for the example sellers: one signed payment buys one response.
 *
 * Three rules, each there because the attack suite found the opposite:
 *
 *  1. A payment is its signed TRANSACTION, not the header around it. The header is a base64 JSON
 *     envelope whose key order, whitespace, extra fields and base64 spelling the sender controls, so a
 *     ledger keyed on header bytes lets one transaction be resubmitted forever under new spellings
 *     (`merchant-replay-reencoded`). The key here is the SHA-256 of the transaction's message, the part
 *     after the signature slots (the fee payer's slot is filled in by the facilitator, and a sender can
 *     write anything into a slot that is not theirs). Keep this in step with src/merchant/scheme/tx-key.ts:
 *     test/seller-ledger.test.ts checks the two agree.
 *
 *  2. Check and record are ONE synchronous step (`claim`). Nothing is awaited between "is it new?" and
 *     "remember it", so ten concurrent copies cannot all pass (`merchant-race`).
 *
 *  3. The ledger is bounded. Every entry has the same lifetime, so the Map (which iterates in insertion
 *     order) is also in expiry order: expired entries are dropped from the front, in O(1) amortised, never
 *     by scanning everything. When it is full it REFUSES new payments instead of evicting old ones: an
 *     evicted entry is a payment that can be replayed. Malformed headers are rejected before they are
 *     recorded, so garbage cannot fill it.
 *
 * Limits: memory is per process (use an atomic set-if-absent in a shared store with several replicas),
 * and an entry is never released, even if the facilitator failed, because a failed settlement may
 * still have moved funds. A client that retries must sign a new payment.
 */

import { createHash } from "node:crypto";

/** Bytes of a Solana wire transaction after its signature section, or undefined if it is not one. */
function messageBytes(wire) {
  // The signature count is a "shortvec": 7 bits per byte, high bit set while more follow.
  let count = 0;
  let shift = 0;
  let i = 0;
  for (;;) {
    if (i >= wire.length || i >= 3) return undefined;
    const byte = wire[i] ?? 0;
    i += 1;
    count |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  const start = i + count * 64;
  if (count === 0 || start >= wire.length) return undefined;
  return wire.subarray(start);
}

/** Key of a base64 transaction. Not a recognisable transaction: the hash of the whole decoded blob. */
export function transactionKey(transactionBase64) {
  const wire = Buffer.from(transactionBase64, "base64");
  return createHash("sha256")
    .update(messageBytes(wire) ?? wire)
    .digest("hex");
}

/** Key of the transaction inside a `PAYMENT-SIGNATURE` envelope; undefined if there is none. */
export function keyOfPaymentHeader(header) {
  try {
    const envelope = JSON.parse(Buffer.from(header, "base64").toString("utf8"));
    const tx = envelope?.payload?.transaction;
    return typeof tx === "string" && tx.length > 0 ? transactionKey(tx) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * @param {{ ttlMs?: number, maxEntries?: number, now?: () => number }} [options]
 * @returns {{ claim(key: string): "new" | "duplicate" | "full", size(): number }}
 */
export function createPaymentLedger({ ttlMs = 10 * 60 * 1000, maxEntries = 10_000, now = Date.now } = {}) {
  const seen = new Map(); // key -> expiry (ms); insertion order is expiry order

  function dropExpired(at) {
    for (const [key, expiresAt] of seen) {
      if (expiresAt > at) break;
      seen.delete(key);
    }
  }

  return {
    claim(key) {
      const at = now();
      dropExpired(at);
      if (seen.has(key)) return "duplicate";
      if (seen.size >= maxEntries) return "full";
      seen.set(key, at + ttlMs);
      return "new";
    },
    size: () => seen.size,
  };
}

/** Express middleware: lets unpaid requests through, refuses malformed and repeated payments. */
export function paymentLedgerMiddleware(ledger) {
  return (req, res, next) => {
    const header = req.headers["payment-signature"];
    if (header === undefined) return next(); // unpaid: the x402 middleware answers 402
    const key = typeof header === "string" ? keyOfPaymentHeader(header) : undefined;
    if (key === undefined) {
      res.status(400).json({ error: "malformed-payment-header" });
      return;
    }
    const verdict = ledger.claim(key);
    if (verdict === "duplicate") {
      res.status(409).json({ error: "payment-already-used" });
      return;
    }
    if (verdict === "full") {
      res.set("retry-after", "60").status(503).json({ error: "ledger-full" });
      return;
    }
    next();
  };
}
