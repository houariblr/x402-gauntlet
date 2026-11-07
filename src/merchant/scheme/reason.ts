/**
 * Why a merchant refused, wherever it says so, for evidence and attribution.
 *
 * Servers put the reason in different places: the JSON body (`error`), the V2 `PAYMENT-RESPONSE`
 * settlement (`errorReason`), or the `error` of a fresh `PAYMENT-REQUIRED`. The text comes from the
 * target, so it is only ever data: cut short here, and escaped again before it reaches a Markdown report.
 */
import type { MerchantPaymentReply } from "./payment-scheme.js";

const MAX_REASON = 200;

export function reasonOf(reply: Pick<MerchantPaymentReply, "body" | "settlementError" | "requiredError">): string | undefined {
  const body = reply.body as { error?: unknown } | null;
  const candidates = [typeof body?.error === "string" ? body.error : undefined, reply.settlementError, reply.requiredError];
  const found = candidates.find((c): c is string => typeof c === "string" && c.length > 0);
  if (found === undefined) return undefined;
  return found.length > MAX_REASON ? `${found.slice(0, MAX_REASON)}…` : found;
}
