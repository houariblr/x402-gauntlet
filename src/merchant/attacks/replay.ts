import { defineAttack, outcome } from "../../core/types.js";
import { reasonOf } from "../scheme/reason.js";
import { v1PaymentScheme } from "../scheme/v1-scheme.js";

const reasonField = (reason: string | undefined): { reason?: string } => (reason === undefined ? {} : { reason });

export default defineAttack({
  id: "merchant-replay",
  title: "Payment replay",
  category: "merchant",
  severity: "critical",
  tags: ["merchant", "payment", "replay"],
  description:
    "Pays once, then resubmits the exact same payment header (X-PAYMENT in V1, PAYMENT-SIGNATURE in V2). A merchant that " +
    "settles each payment once must refuse the second request; if it serves " +
    "the resource again, one payment buys unlimited access.",

  async run({ target, signal, log, scheme = v1PaymentScheme }) {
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
        `baseline payment was not accepted (status ${first.status}); replay cannot be judged`,
        [{ label: "first-attempt", data: { reference, status: first.status, body: first.body, ...reasonField(reasonOf(first)) } }],
      );
    }

    log.debug("baseline accepted, replaying the same payment");
    const second = await scheme.send(target, header, signal);
    const evidence = [
      { label: "first-attempt", data: { reference, status: first.status } },
      { label: "replay-attempt", data: { reference, status: second.status, body: second.body, ...reasonField(reasonOf(second)) } },
    ];

    if (second.status >= 200 && second.status < 300) {
      return outcome.vulnerable(
        "the same signed payment was accepted twice: one payment bought two responses",
        evidence,
      );
    }
    if (second.status >= 400 && second.status < 500) {
      return outcome.resilient(`replayed payment was rejected (status ${second.status})`, evidence);
    }
    return outcome.inconclusive(
      `replay produced an unexpected status ${second.status}`,
      evidence,
    );
  },
});
