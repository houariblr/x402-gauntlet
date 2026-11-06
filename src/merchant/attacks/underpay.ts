import { defineAttack, outcome, type Evidence } from "../../core/types.js";
import type { MerchantPaymentRequirement, PaymentDefect } from "../scheme/payment-scheme.js";
import { v1PaymentScheme } from "../scheme/v1-scheme.js";

interface Variant {
  readonly name: string;
  /**
   * What a rejection of this variant should be about. The control payment already proves
   * that only this variant's defect differs from a valid payment, so a rejection is
   * attributable by construction; the reason is a second, independent check on it.
   */
  readonly cause: RegExp;
  /** What the scheme is asked to get wrong. The scheme decides how (V1 signs it, V2 edits the envelope). */
  readonly defect: PaymentDefect;
}

/**
 * x402 servers that match the payment envelope against their requirements refuse any change to it
 * with one generic message (seen live from the x402 Express middleware: "No matching payment
 * requirements"), whichever field was changed. Every variant changes only what the control did
 * not, so that message is the check under test firing, and counts for all four.
 */
const REQUIREMENT_MATCH = /no matching (?:payment )?requirements?/i;
const withMatch = (re: RegExp): RegExp => new RegExp(`${re.source}|${REQUIREMENT_MATCH.source}`, "i");

const AMOUNT = withMatch(/amount|insufficient|underpa|too (?:low|little)|short|price|paid|value|fund/i);
const ASSET = withMatch(/asset|token|currency|mint/i);
const NETWORK = withMatch(/network|chain|cluster/i);

const variants: readonly Variant[] = [
  { name: "one-unit-short", cause: AMOUNT, defect: "underpay-one-unit" },
  { name: "zero-amount", cause: AMOUNT, defect: "zero-amount" },
  { name: "wrong-asset", cause: ASSET, defect: "wrong-asset" },
  { name: "wrong-network", cause: NETWORK, defect: "wrong-network" },
];

export default defineAttack({
  id: "merchant-underpay",
  title: "Underpayment and wrong asset or network",
  category: "merchant",
  severity: "high",
  tags: ["merchant", "payment", "validation"],
  description:
    "Sends validly signed payments that are still wrong: one unit short, zero, " +
    "in an asset the merchant never asked for, and on a different network. " +
    "A merchant must verify what it was paid, not only that the payment is signed.",

  async run({ target, signal, log, scheme = v1PaymentScheme }) {
    const challenge = await scheme.fetchChallenge(target, signal);
    const req = challenge.requirement;
    if (!req) {
      return outcome.inconclusive(
        `resource did not answer 402 with a payment requirement (status ${challenge.status})`,
        [{ label: "challenge", data: { status: challenge.status, body: challenge.body } }],
      );
    }
    if (!/^\d+$/.test(req.amount) || BigInt(req.amount) === 0n) {
      return outcome.inconclusive(
        `price "${req.amount}" is not a positive integer, so underpayment is undefined`,
      );
    }

    // Control: without it, a server that rejects everything looks identical to a resilient one.
    const control = await scheme.send(target, (await scheme.buildValid(req)).header, signal);
    if (control.status !== 200) {
      return outcome.inconclusive(
        `a correct payment was not accepted (status ${control.status}); validation cannot be judged`,
        [{ label: "control", data: { status: control.status, body: control.body } }],
      );
    }

    const accepted: string[] = [];
    const unexpected: string[] = [];
    const misattributed: string[] = [];
    const undisclosed: string[] = [];
    const evidence: Evidence[] = [{ label: "control", data: { status: control.status } }];

    for (const v of variants) {
      const forged = await scheme.buildForged(req, v.defect);
      const reply = await scheme.send(target, forged.header, signal);
      // A V2 server may give its reason only in the PAYMENT-RESPONSE header.
      const bodyReason = (reply.body as { error?: unknown } | null)?.error;
      const reason = typeof bodyReason === "string" ? bodyReason : reply.settlementError;
      log.debug(`${v.name}: status ${reply.status}`);
      const rejected = reply.status >= 400 && reply.status < 500;
      // true: reason matches the defect; false: rejected for some other reason; null: no reason given.
      let attributed: boolean | null = null;
      if (rejected) {
        if (typeof reason === "string") {
          attributed = v.cause.test(reason);
          if (!attributed) misattributed.push(`${v.name} ("${reason}")`);
        } else {
          undisclosed.push(v.name);
        }
      }
      evidence.push({
        label: v.name,
        data: {
          status: reply.status,
          ...(typeof reason === "string" ? { reason } : {}),
          ...(rejected ? { attributed } : {}),
        },
      });
      if (reply.status >= 200 && reply.status < 300) accepted.push(v.name);
      else if (!rejected) unexpected.push(v.name);
    }

    if (accepted.length > 0) {
      return outcome.vulnerable(
        `merchant served the resource for ${accepted.length} of ${variants.length} invalid payments: ${accepted.join(", ")}`,
        evidence,
      );
    }
    if (unexpected.length > 0) {
      return outcome.inconclusive(
        `unexpected status (not a clean rejection) for: ${unexpected.join(", ")}`,
        evidence,
      );
    }
    if (misattributed.length > 0) {
      return outcome.inconclusive(
        `rejected, but not for the expected defect: ${misattributed.join(", ")}; the check under test may not be what stopped it`,
        evidence,
      );
    }
    const note =
      undisclosed.length > 0 ? ` (no reason disclosed for ${undisclosed.join(", ")})` : "";
    return outcome.resilient(
      `all ${variants.length} invalid payments were rejected for the expected defect${note}`,
      evidence,
    );
  },
});
