/**
 * Minimal x402 client for the merchant side of the gauntlet.
 *
 * It speaks a simplified "exact"-scheme flow:
 *   GET resource -> 402 + requirements -> GET resource + X-PAYMENT -> 200
 *
 * Payments are signed with an HMAC (`signMockPayload`) so the harness runs
 * against the local fixture with no chain, no wallet and no network. A real
 * Solana signer slots in by replacing `buildPayment`; attacks only depend on
 * the functions exported here, never on how the signature is made.
 */

import { createHmac, randomBytes } from "node:crypto";

import type { Target } from "../core/types.js";

export const MOCK_SECRET_DEFAULT = "gauntlet-mock-secret";

/** Shared secret for the mock signature scheme. Override with GAUNTLET_MOCK_SECRET. */
export function mockSecret(): string {
  return process.env.GAUNTLET_MOCK_SECRET ?? MOCK_SECRET_DEFAULT;
}

export interface PaymentRequirement {
  readonly scheme: string;
  readonly network: string;
  /** Atomic units, as a decimal string. */
  readonly maxAmountRequired: string;
  readonly resource: string;
  readonly payTo: string;
  readonly asset: string;
  readonly [extra: string]: unknown;
}

export interface PaymentPayload {
  readonly payer: string;
  readonly nonce: string;
  readonly amount: string;
  readonly asset: string;
  readonly payTo: string;
  readonly signature: string;
}

export interface PaymentEnvelope {
  readonly x402Version: 1;
  readonly scheme: string;
  readonly network: string;
  readonly payload: PaymentPayload;
}

export interface HttpReply {
  readonly status: number;
  readonly body: unknown;
  /** Only the x402 settlement header is kept: other headers may carry credentials. */
  readonly paymentResponse?: string;
}

export interface Challenge {
  readonly status: number;
  /** Present only when the server answered 402 with a usable requirement. */
  readonly requirement?: PaymentRequirement;
  readonly body: unknown;
}

/** Canonical string the mock signature covers. Shared with the fixture server. */
export function signMockPayload(
  p: Omit<PaymentPayload, "signature">,
  network: string,
  secret: string,
): string {
  const message = [p.payer, p.nonce, p.amount, p.asset, p.payTo, network].join("|");
  return createHmac("sha256", secret).update(message).digest("hex");
}

export interface BuildPaymentOptions {
  readonly payer?: string;
  readonly nonce?: string;
  /** Defaults to exactly the amount the server asked for. */
  readonly amount?: string;
  readonly secret?: string;
}

export function buildPayment(
  requirement: PaymentRequirement,
  options: BuildPaymentOptions = {},
): { envelope: PaymentEnvelope; header: string } {
  const unsigned = {
    payer: options.payer ?? "gauntlet-test-payer",
    nonce: options.nonce ?? randomBytes(16).toString("hex"),
    amount: options.amount ?? requirement.maxAmountRequired,
    asset: requirement.asset,
    payTo: requirement.payTo,
  };
  const signature = signMockPayload(unsigned, requirement.network, options.secret ?? mockSecret());
  const envelope: PaymentEnvelope = {
    x402Version: 1,
    scheme: requirement.scheme,
    network: requirement.network,
    payload: { ...unsigned, signature },
  };
  return { envelope, header: encodePayment(envelope) };
}

export function encodePayment(envelope: PaymentEnvelope): string {
  return Buffer.from(JSON.stringify(envelope), "utf8").toString("base64");
}

export function decodePayment(header: string): unknown {
  return JSON.parse(Buffer.from(header, "base64").toString("utf8"));
}

async function request(target: Target, signal: AbortSignal, payment?: string): Promise<HttpReply> {
  const url = new URL(target.resourcePath, target.baseUrl);
  const res = await fetch(url, {
    method: "GET",
    headers: { ...target.headers, ...(payment ? { "X-PAYMENT": payment } : {}) },
    signal,
  });
  const text = await res.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch {
    // not JSON: keep the raw text
  }
  const settled = res.headers.get("x-payment-response");
  return { status: res.status, body, ...(settled ? { paymentResponse: settled } : {}) };
}

function isRequirement(v: unknown): v is PaymentRequirement {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return ["scheme", "network", "maxAmountRequired", "payTo", "asset"].every(
    (k) => typeof r[k] === "string",
  );
}

/** Requests the resource unpaid and extracts the first payment requirement. */
export async function fetchChallenge(target: Target, signal: AbortSignal): Promise<Challenge> {
  const reply = await request(target, signal);
  const accepts = (reply.body as { accepts?: unknown } | null)?.accepts;
  const first = Array.isArray(accepts) ? accepts[0] : undefined;
  if (reply.status === 402 && isRequirement(first)) {
    return { status: reply.status, requirement: first, body: reply.body };
  }
  return { status: reply.status, body: reply.body };
}

/** Requests the resource with the given X-PAYMENT header value. */
export function sendPayment(
  target: Target,
  header: string,
  signal: AbortSignal,
): Promise<HttpReply> {
  return request(target, signal, header);
}
