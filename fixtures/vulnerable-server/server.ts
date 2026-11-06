/**
 * Local x402-style merchant used as the gauntlet's self-test target.
 *
 * - `vulnerable`: validates the signature, amount, asset, payee and network,
 *   but never remembers a payment, so a captured X-PAYMENT header can be
 *   replayed forever.
 * - `fixed`: same checks, plus a single-use settlement record.
 *
 * Every attack must report `vulnerable` against the first and `resilient`
 * against the second. If it doesn't, the attack is wrong, not the server.
 */

import { timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import {
  decodePayment,
  mockSecret,
  signMockPayload,
  type PaymentPayload,
} from "../../src/merchant/client.js";

export type FixtureMode = "vulnerable" | "fixed";

/**
 * Individually switchable defects:
 * - replay:   never records a payment, so any payment can be reused.
 * - underpay: skips the amount check.
 * - asset:    skips the asset check.
 * - network:  skips the network check (and trusts the network the client names).
 * - race:     records a payment only after a delay, so concurrent requests all pass the "unused" check.
 */
export const FLAWS = ["replay", "underpay", "asset", "network", "race"] as const;
export type Flaw = (typeof FLAWS)[number];

export interface FixtureOptions {
  readonly mode: FixtureMode;
  /** Overrides `mode`: exactly these defects are active (an empty list behaves like `fixed`). */
  readonly flaws?: readonly Flaw[];
  /** 0 picks a free port. */
  readonly port?: number;
  readonly network?: string;
  readonly secret?: string;
  /** Atomic units. */
  readonly price?: string;
}

export interface FixtureStats {
  readonly challenges: number;
  readonly accepted: number;
  readonly rejected: number;
}

export interface FixtureServer {
  readonly mode: FixtureMode;
  readonly flaws: readonly Flaw[];
  readonly baseUrl: string;
  readonly resourcePath: string;
  stats(): FixtureStats;
  close(): Promise<void>;
}

const PAY_TO = "FixtureMerchant1111111111111111111111111111";
const ASSET = "USDC-devnet";

export async function startFixtureServer(options: FixtureOptions): Promise<FixtureServer> {
  const network = options.network ?? "solana-devnet";
  const secret = options.secret ?? mockSecret();
  const price = options.price ?? "1000";
  const flaws = new Set<Flaw>(options.flaws ?? (options.mode === "vulnerable" ? FLAWS : []));
  const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));
  const settled = new Set<string>();
  const counters = { challenges: 0, accepted: 0, rejected: 0 };

  const requirementFor = (resource: string) => ({
    scheme: "exact",
    network,
    maxAmountRequired: price,
    resource,
    description: "Weather data",
    mimeType: "application/json",
    payTo: PAY_TO,
    asset: ASSET,
    maxTimeoutSeconds: 60,
  });

  function verify(header: string): { ok: true; payload: PaymentPayload } | { ok: false; reason: string } {
    let envelope: unknown;
    try {
      envelope = decodePayment(header);
    } catch {
      return { ok: false, reason: "malformed X-PAYMENT header" };
    }
    const e = envelope as { network?: unknown; payload?: Partial<PaymentPayload> } | null;
    const p = e?.payload;
    if (!p || typeof e?.network !== "string") return { ok: false, reason: "malformed payment" };
    for (const k of ["payer", "nonce", "amount", "asset", "payTo", "signature"] as const) {
      if (typeof p[k] !== "string") return { ok: false, reason: `missing field ${k}` };
    }
    const full = p as PaymentPayload;

    if (!flaws.has("network") && e.network !== network) return { ok: false, reason: "wrong network" };
    if (!flaws.has("asset") && full.asset !== ASSET) return { ok: false, reason: "wrong asset" };
    if (full.payTo !== PAY_TO) return { ok: false, reason: "wrong payee" };
    if (!/^\d+$/.test(full.amount)) return { ok: false, reason: "malformed amount" };
    if (!flaws.has("underpay") && BigInt(full.amount) < BigInt(price)) {
      return { ok: false, reason: "insufficient amount" };
    }

    // With the network flaw the server trusts whatever network the client signed for.
    const signedNetwork = flaws.has("network") ? e.network : network;
    const expected = Buffer.from(signMockPayload(full, signedNetwork, secret));
    const given = Buffer.from(full.signature);
    if (expected.length !== given.length || !timingSafeEqual(expected, given)) {
      return { ok: false, reason: "invalid signature" };
    }
    return { ok: true, payload: full };
  }

  const server: Server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://fixture");
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(body));
    };

    if (url.pathname === "/health") return json(200, { ok: true });
    if (url.pathname !== "/weather") return json(404, { error: "not found" });

    const header = req.headers["x-payment"];
    const accepts = [requirementFor(url.pathname)];

    if (typeof header !== "string") {
      counters.challenges += 1;
      return json(402, { x402Version: 1, error: "X-PAYMENT header is required", accepts });
    }

    const verdict = verify(header);
    if (!verdict.ok) {
      counters.rejected += 1;
      return json(402, { x402Version: 1, error: verdict.reason, accepts });
    }

    if (!flaws.has("replay")) {
      if (settled.has(verdict.payload.nonce)) {
        counters.rejected += 1;
        return json(402, { x402Version: 1, error: "payment already used", accepts });
      }
      // Correct: check and record with no await in between, so concurrent requests cannot both pass.
      // Race flaw: a slow "settlement" step sits between the check and the record.
      if (flaws.has("race")) await sleep(25);
      settled.add(verdict.payload.nonce);
    }

    counters.accepted += 1;
    const receipt = Buffer.from(
      JSON.stringify({ success: true, network, transaction: `mock-${verdict.payload.nonce}` }),
    ).toString("base64");
    return json(200, { report: { city: "Algiers", tempC: 21 } }, { "x-payment-response": receipt });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, "127.0.0.1", resolve);
  });
  const { port } = server.address() as AddressInfo;

  return {
    mode: options.mode,
    flaws: [...flaws],
    baseUrl: `http://127.0.0.1:${port}`,
    resourcePath: "/weather",
    stats: () => ({ ...counters }),
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        server.closeAllConnections();
      }),
  };
}
