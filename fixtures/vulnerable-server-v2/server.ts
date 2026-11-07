import { createServer, type Server } from "node:http";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { transactionKey } from "../../src/merchant/scheme/tx-key.js";
import { decodeHeader, encodeHeader, PAYMENT_REQUIRED_HEADER, PAYMENT_RESPONSE_HEADER, PAYMENT_SIGNATURE_HEADER, type PaymentRequirementV2 } from "../../src/merchant/scheme/v2-transport.js";

export const V2_FIXTURE_REQUIREMENT: PaymentRequirementV2 = Object.freeze({
  scheme: "exact",
  network: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
  amount: "1000",
  payTo: "2cykbix6dG5fYJpjEAsAPRr24qP6mwgNrnnmF2iZ2NXo",
  asset: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
  extra: { feePayer: "CKPKJWNdJEqa81x7CkZ14BVPiY6y16Sxs7owznqtWYp5" },
});

export const V2_FIXTURE_FLAWS = ["replay", "underpay", "asset", "network", "race", "serve-before-settle", "header-ledger", "trust-envelope"] as const;
export type V2FixtureFlaw = (typeof V2_FIXTURE_FLAWS)[number];
export interface V2FixtureEvent {
  readonly paymentId: string;
  readonly served: boolean;
  readonly settled: boolean;
  readonly reason: string;
}
export interface V2FixtureOptions {
  readonly flaws?: readonly V2FixtureFlaw[];
  readonly requirement?: PaymentRequirementV2;
}
export interface RunningV2Fixture {
  readonly baseUrl: string;
  readonly resourcePath: string;
  readonly events: V2FixtureEvent[];
  close(): Promise<void>;
}

interface V2Envelope {
  readonly x402Version?: unknown;
  readonly accepted?: PaymentRequirementV2;
  readonly payload?: { readonly transaction?: unknown };
}

function json(res: import("node:http").ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

/** Local-only protocol simulator. It never submits a transaction to Solana. */
export async function startV2Fixture(options: V2FixtureOptions = {}): Promise<RunningV2Fixture> {
  const flaws = new Set(options.flaws ?? []);
  // Loaded here, not at the top: it pulls in the Solana library, which the CLI's V1 runs must not load
  // (the CLI imports this file only for its flaw list and requirement).
  const { inspectTransfer } = await import("../../src/merchant/scheme/tx-inspect.js");
  const requirement = options.requirement ?? V2_FIXTURE_REQUIREMENT;
  const used = new Set<string>();
  const events: V2FixtureEvent[] = [];

  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    if (url.pathname !== "/resource") {
      json(res, 404, { error: "not-found" });
      return;
    }
    const signature = req.headers[PAYMENT_SIGNATURE_HEADER];
    if (typeof signature !== "string") {
      res.setHeader(PAYMENT_REQUIRED_HEADER, encodeHeader({ x402Version: 2, accepts: [requirement] }));
      json(res, 402, { error: "payment-required" });
      return;
    }

    let envelope: V2Envelope;
    try {
      envelope = decodeHeader<V2Envelope>(signature);
    } catch {
      json(res, 400, { error: "malformed-payment-header" });
      return;
    }
    const tx = envelope.payload?.transaction;
    if (envelope.x402Version !== 2 || typeof tx !== "string" || !tx.length) {
      json(res, 400, { error: "malformed-payment-payload" });
      return;
    }

    // A payment is its signed transaction, not the header around it: the sender controls the
    // header's key order, whitespace, extra fields and base64 spelling (see tx-key.ts).
    // `header-ledger` is the planted defect: remember payments by the header's bytes instead.
    const paymentId = flaws.has("header-ledger")
      ? createHash("sha256").update(signature).digest("hex")
      : transactionKey(tx);
    const accepted = envelope.accepted;
    let reason = "";
    const amountIsCanonical = typeof accepted?.amount === "string" && /^(0|[1-9][0-9]*)$/.test(accepted.amount);
    if (!accepted || accepted.scheme !== requirement.scheme || accepted.payTo !== requirement.payTo) {
      reason = "requirement-mismatch";
    } else if (!flaws.has("network") && accepted.network !== requirement.network) {
      reason = "network-mismatch";
    } else if (!flaws.has("asset") && accepted.asset !== requirement.asset) {
      reason = "asset-mismatch";
    } else if (!flaws.has("underpay") && (!amountIsCanonical || BigInt(accepted.amount) !== BigInt(requirement.amount))) {
      reason = "amount-mismatch";
    } else if (!amountIsCanonical) {
      reason = "invalid-amount";
    } else if (!flaws.has("trust-envelope")) {
      // What was PAID is in the signed transaction; the envelope only says what the sender claims.
      // `trust-envelope` is the planted defect: believe the envelope and never read the transaction.
      // `underpay` and `asset` skip their half of this check as well as the envelope's.
      const transfer = inspectTransfer(tx);
      if (!transfer) reason = "invalid-transaction";
      else if (!flaws.has("asset") && transfer.mint !== requirement.asset) reason = "asset-mismatch";
      else if (!flaws.has("underpay") && transfer.amount !== BigInt(requirement.amount)) reason = "amount-mismatch";
    }

    if (reason) {
      res.setHeader(PAYMENT_RESPONSE_HEADER, encodeHeader({ success: false, errorReason: reason }));
      json(res, 402, { error: reason });
      return;
    }

    if (!flaws.has("replay") && used.has(paymentId)) {
      res.setHeader(PAYMENT_RESPONSE_HEADER, encodeHeader({ success: false, errorReason: "payment-already-used" }));
      json(res, 409, { error: "payment-already-used" });
      return;
    }

    // Deliberate check-then-record gap for the race fixture. The normal path
    // has no await between duplicate check and insertion. The gap is a real
    // timer (as in the V1 fixture), not setImmediate: a single event-loop turn
    // is shorter than the spread of arrival times of concurrent connections,
    // so the first request could finish recording before the others were read.
    if (flaws.has("race")) await new Promise<void>((resolve) => setTimeout(resolve, 25));
    used.add(paymentId);

    const forceSettlementFailure = url.searchParams.get("settlement") === "fail";
    const settled = !forceSettlementFailure;
    res.setHeader(PAYMENT_RESPONSE_HEADER, encodeHeader({
      success: settled,
      ...(settled ? {} : { errorReason: "simulated-settlement-failure" }),
    }));

    const served = settled || flaws.has("serve-before-settle");
    events.push({ paymentId, served, settled, reason: settled ? "settled" : "settlement-failed" });
    if (served) json(res, 200, { data: "local-fixture-resource", served: true, settled });
    else json(res, 402, { error: "settlement-failed", served: false });
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("fixture failed to bind a TCP port");
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    resourcePath: "/resource",
    events,
    close: () => new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve())),
  };
}
