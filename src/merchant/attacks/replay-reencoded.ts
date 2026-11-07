import { defineAttack, outcome, type Evidence } from "../../core/types.js";
import { v1PaymentScheme } from "../scheme/v1-scheme.js";
import { reasonOf } from "../scheme/reason.js";

export default defineAttack({
  id: "merchant-replay-reencoded",
  title: "Replay of one signed transaction under a re-encoded envelope",
  category: "merchant",
  severity: "critical",
  tags: ["merchant", "payment", "replay"],
  schemes: ["v2"],
  description:
    "Pays once, then resubmits the SAME signed transaction inside differently spelled envelopes " +
    "(other key order and an extra field, a changed resource description, pretty-printed JSON, " +
    "base64url). A merchant that remembers used payments by the bytes of the header, instead of by " +
    "the transaction inside, serves each spelling again: one payment buys unlimited access. " +
    "`merchant-replay` resends the identical header and cannot see this.",

  async run({ target, signal, log, scheme = v1PaymentScheme }) {
    if (!scheme.reencode) {
      return outcome.skipped(
        `the ${scheme.id} payment scheme cannot respell a signed payment without invalidating it`,
      );
    }
    const challenge = await scheme.fetchChallenge(target, signal);
    if (!challenge.requirement) {
      return outcome.inconclusive(
        `resource did not answer 402 with a payment requirement (status ${challenge.status})`,
        [{ label: "challenge", data: { status: challenge.status, body: challenge.body } }],
      );
    }

    const { header, reference } = await scheme.buildValid(challenge.requirement);
    const first = await scheme.send(target, header, signal);
    if (first.status !== 200) {
      return outcome.inconclusive(
        `baseline payment was not accepted (status ${first.status}); re-encoded replay cannot be judged`,
        [{ label: "first-attempt", data: { reference, status: first.status, reason: reasonOf(first) ?? null } }],
      );
    }

    const evidence: Evidence[] = [{ label: "first-attempt", data: { reference, status: first.status } }];
    const served: string[] = [];
    const unexpected: string[] = [];
    for (const variant of scheme.reencode(header)) {
      const reply = await scheme.send(target, variant.header, signal);
      log.debug(`${variant.name}: status ${reply.status}`);
      const reason = reasonOf(reply);
      evidence.push({
        label: variant.name,
        data: { status: reply.status, ...(reason !== undefined ? { reason } : {}) },
      });
      if (reply.status >= 200 && reply.status < 300) served.push(variant.name);
      else if (!(reply.status >= 400 && reply.status < 500)) unexpected.push(`${variant.name} (${reply.status})`);
    }

    if (served.length > 0) {
      return outcome.vulnerable(
        `the same signed transaction was served again under ${served.length} re-encoded envelope(s): ${served.join(", ")}; used payments are remembered by header bytes, not by transaction`,
        evidence,
      );
    }
    if (unexpected.length > 0) {
      return outcome.inconclusive(
        `unexpected status (not a clean rejection) for: ${unexpected.join(", ")}`,
        evidence,
      );
    }
    return outcome.resilient(
      `every re-encoded copy of the same signed transaction was rejected (${evidence.length - 1} variants)`,
      evidence,
    );
  },
});
