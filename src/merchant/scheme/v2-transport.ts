/**
 * x402 protocol V2 transport (HTTP header framing only — no signing here).
 *
 * V2 moves payment data out of the body and into three headers:
 * `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, each a
 * base64url-JSON blob. See specs/transports-v2/http.md and
 * specs/x402-specification-v2.md in coinbase/x402.
 *
 * Sources disagree on one shape: the spec's own example nests a single
 * `accepted` object; at least one real V2 server implementation (x402-solana)
 * sends an `accepts` array, matching V1's shape. `normalizeAccepted` below
 * accepts either, because rejecting a real server's framing on a shape
 * technicality would be a false negative, not a security finding.
 */

import type { Target } from "../../core/types.js";
import { bodyOf, fetchLimited } from "../safe-fetch.js";

export const PAYMENT_REQUIRED_HEADER = "payment-required";
export const PAYMENT_SIGNATURE_HEADER = "payment-signature";
export const PAYMENT_RESPONSE_HEADER = "payment-response";

export interface ResourceDescriptor {
  readonly url?: string;
  readonly description?: string;
  readonly mimeType?: string;
}

export interface PaymentRequirementV2 {
  readonly scheme: string;
  /** CAIP-2, e.g. "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1" for Solana devnet. */
  readonly network: string;
  /** Atomic units, as a decimal string. */
  readonly amount: string;
  readonly payTo: string;
  readonly asset: string;
  readonly maxTimeoutSeconds?: number;
  /** Scheme-specific extras. For Solana "exact", may carry `feePayer`. */
  readonly extra?: Readonly<Record<string, unknown>>;
}

export interface PaymentRequiredV2 {
  readonly x402Version: 2;
  readonly error?: string;
  readonly resource?: ResourceDescriptor;
  readonly accepts: readonly PaymentRequirementV2[];
}

export interface ChallengeV2 {
  readonly status: number;
  readonly requirement?: PaymentRequirementV2;
  readonly resource?: ResourceDescriptor;
  readonly raw: unknown;
}

export interface PaymentResponseV2 {
  readonly success: boolean;
  readonly errorReason?: string;
  readonly transaction?: string;
  readonly network?: string;
  readonly payer?: string;
}

export function encodeHeader(value: unknown): string {
  return Buffer.from(JSON.stringify(value), "utf8").toString("base64");
}

export function decodeHeader<T>(header: string): T {
  return JSON.parse(Buffer.from(header, "base64").toString("utf8")) as T;
}

/** Accepts the spec's singular `accepted` or a real server's `accepts` array. */
function normalizeAccepted(body: Record<string, unknown>): PaymentRequirementV2[] {
  if (Array.isArray(body.accepts)) return body.accepts as PaymentRequirementV2[];
  if (body.accepted && typeof body.accepted === "object") {
    return [body.accepted as PaymentRequirementV2];
  }
  return [];
}

function isRequirement(v: unknown): v is PaymentRequirementV2 {
  if (typeof v !== "object" || v === null) return false;
  const r = v as Record<string, unknown>;
  return (
    typeof r.scheme === "string" &&
    typeof r.network === "string" &&
    typeof r.amount === "string" &&
    typeof r.payTo === "string" &&
    typeof r.asset === "string"
  );
}

/**
 * Parses a 402 response's `PAYMENT-REQUIRED` header. Returns `requirement:
 * undefined` (never throws) when the header is absent or malformed, so a
 * caller can tell "not V2" apart from a hard failure.
 */
export function parseChallenge(status: number, headerValue: string | null, body: unknown): ChallengeV2 {
  if (status !== 402 || headerValue === null) return { status, raw: body };
  let decoded: unknown;
  try {
    decoded = decodeHeader(headerValue);
  } catch {
    return { status, raw: body };
  }
  if (typeof decoded !== "object" || decoded === null) return { status, raw: decoded };
  const rec = decoded as Record<string, unknown>;
  const [first] = normalizeAccepted(rec);
  if (!isRequirement(first)) return { status, raw: decoded };
  return {
    status,
    requirement: first,
    resource: rec.resource as ResourceDescriptor | undefined,
    raw: decoded,
  };
}

function isPaymentResponse(v: unknown): v is PaymentResponseV2 {
  return typeof v === "object" && v !== null && typeof (v as Record<string, unknown>).success === "boolean";
}

/** Parses a `PAYMENT-RESPONSE` header. Returns `undefined` if absent or malformed. */
export function parseSettlement(headerValue: string | null): PaymentResponseV2 | undefined {
  if (headerValue === null) return undefined;
  try {
    const decoded = decodeHeader(headerValue);
    return isPaymentResponse(decoded) ? decoded : undefined;
  } catch {
    return undefined;
  }
}

export interface HttpReplyV2 {
  readonly status: number;
  readonly body: unknown;
  readonly settlement?: PaymentResponseV2;
  /** The `error` a refusal's `PAYMENT-REQUIRED` header carries, when the server explains itself there. */
  readonly requiredError?: string;
}

function errorOfRequiredHeader(header: string | null): string | undefined {
  if (header === null) return undefined;
  try {
    const error = (decodeHeader<unknown>(header) as { error?: unknown } | null)?.error;
    return typeof error === "string" ? error : undefined;
  } catch {
    return undefined;
  }
}

async function request(target: Target, signal: AbortSignal, signature?: string): Promise<{
  status: number;
  body: unknown;
  requiredHeader: string | null;
  responseHeader: string | null;
}> {
  const url = new URL(target.resourcePath, target.baseUrl);
  const res = await fetchLimited(url, {
    headers: {
      ...target.headers,
      ...(signature ? { [PAYMENT_SIGNATURE_HEADER]: signature } : {}),
    },
    signal,
  });
  return {
    status: res.status,
    body: bodyOf(res),
    requiredHeader: res.headers.get(PAYMENT_REQUIRED_HEADER),
    responseHeader: res.headers.get(PAYMENT_RESPONSE_HEADER),
  };
}

/** Requests the resource unpaid and parses a V2 payment requirement, if any. */
export async function fetchChallengeV2(target: Target, signal: AbortSignal): Promise<ChallengeV2> {
  const reply = await request(target, signal);
  return parseChallenge(reply.status, reply.requiredHeader, reply.body);
}

/** Requests the resource with a signed `PAYMENT-SIGNATURE` header value. */
export async function sendPaymentV2(
  target: Target,
  signatureHeader: string,
  signal: AbortSignal,
): Promise<HttpReplyV2> {
  const reply = await request(target, signal, signatureHeader);
  return {
    status: reply.status,
    body: reply.body,
    settlement: parseSettlement(reply.responseHeader),
    ...(errorOfRequiredHeader(reply.requiredHeader) !== undefined
      ? { requiredError: errorOfRequiredHeader(reply.requiredHeader) as string }
      : {}),
  };
}
