/**
 * Identity of a payment, for "has this payment been used before?" checks.
 *
 * A payment must be recognised by the signed transaction it carries, never by the bytes of the
 * HTTP header around it. The header is a base64 JSON envelope whose key order, whitespace, extra
 * fields and base64 spelling the sender controls: keying on it lets one signed transaction be
 * resubmitted forever under new spellings (see the `merchant-replay-reencoded` attack).
 *
 * The key is the SHA-256 of the transaction's *message* (everything after the signature slots).
 * Signatures are left out on purpose: the fee payer's slot is empty when the client sends the
 * payment and filled in by the facilitator, and a sender can put anything in a slot it does not own.
 */

import { createHash } from "node:crypto";

/** Bytes of a Solana wire transaction after its signature section, or undefined if it is not one. */
function messageBytes(wire: Uint8Array): Uint8Array | undefined {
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

/**
 * Key of a base64 transaction. If the bytes are not a recognisable transaction the key is the hash of
 * the whole decoded blob, so any two spellings of the same bytes still collide.
 */
export function transactionKey(transactionBase64: string): string {
  const wire = Buffer.from(transactionBase64, "base64");
  return createHash("sha256")
    .update(messageBytes(wire) ?? wire)
    .digest("hex");
}

/** Key of the transaction inside a `PAYMENT-SIGNATURE` envelope; undefined if there is none. */
export function envelopeTransactionKey(header: string): string | undefined {
  try {
    const envelope = JSON.parse(Buffer.from(header, "base64").toString("utf8")) as {
      payload?: { transaction?: unknown };
    } | null;
    const tx = envelope?.payload?.transaction;
    return typeof tx === "string" && tx.length > 0 ? transactionKey(tx) : undefined;
  } catch {
    return undefined;
  }
}
