import { defineAttack, outcome, type Evidence } from "../../core/types.js";
import {
  buildPayment,
  fetchChallenge,
  sendPayment,
  type PaymentRequirement,
} from "../client.js";

interface Variant {
  readonly name: string;
  /**
   * What a rejection of this variant should be about. The control payment already proves
   * that only this variant's defect differs from a valid payment, so a rejection is
   * attributable by construction; the reason is a second, independent check on it.
   */
  readonly cause: RegExp;
  /** Returns the X-PAYMENT header for a deliberately invalid payment. */
  readonly header: (req: PaymentRequirement) => string;
}

const AMOUNT = /amount|insufficient|underpa|too (?:low|little)|short|price|paid|value|fund/i;
const ASSET = /asset|token|currency|mint/i;
const NETWORK = /network|chain|cluster/i;

const variants: readonly Variant[] = [
  {
    name: "one-unit-short",
    cause: AMOUNT,
    header: (req) =>
      buildPayment(req, { amount: (BigInt(req.maxAmountRequired) - 1n).toString() }).header,
  },
  {
    name: "zero-amount",
    cause: AMOUNT,
    header: (req) => buildPayment(req, { amount: "0" }).header,
  },
  {
    name: "wrong-asset",
    cause: ASSET,
    header: (req) => buildPayment({ ...req, asset: "gauntlet-fake-asset" }).header,
  },
  {
    name: "wrong-network",
    cause: NETWORK,
    header: (req) =>
      buildPayment({ ...req, network: req.network === "gauntlet-fake-net" ? "other" : "gauntlet-fake-net" })
        .header,
  },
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

  async run({ target, signal, log }) {
    const challenge = await fetchChallenge(target, signal);
    const req = challenge.requirement;
    if (!req) {
      return outcome.inconclusive(
        `resource did not answer 402 with a payment requirement (status ${challenge.status})`,
        [{ label: "challenge", data: { status: challenge.status, body: challenge.body } }],
      );
    }
    if (!/^\d+$/.test(req.maxAmountRequired) || BigInt(req.maxAmountRequired) === 0n) {
      return outcome.inconclusive(
        `price "${req.maxAmountRequired}" is not a positive integer, so underpayment is undefined`,
      );
    }

    // Control: without it, a server that rejects everything looks identical to a resilient one.
    const control = await sendPayment(target, buildPayment(req).header, signal);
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
      const reply = await sendPayment(target, v.header(req), signal);
      const reason = (reply.body as { error?: unknown } | null)?.error;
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
