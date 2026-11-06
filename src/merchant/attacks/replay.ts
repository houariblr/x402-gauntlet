import { defineAttack, outcome } from "../../core/types.js";
import { buildPayment, fetchChallenge, sendPayment } from "../client.js";

export default defineAttack({
  id: "merchant-replay",
  title: "Payment replay",
  category: "merchant",
  severity: "critical",
  tags: ["merchant", "payment", "replay"],
  description:
    "Pays once, then resubmits the exact same X-PAYMENT header. A merchant that " +
    "settles each payment once must refuse the second request; if it serves " +
    "the resource again, one payment buys unlimited access.",

  async run({ target, signal, log }) {
    const challenge = await fetchChallenge(target, signal);
    if (!challenge.requirement) {
      return outcome.inconclusive(
        `resource did not answer 402 with a payment requirement (status ${challenge.status})`,
        [{ label: "challenge", data: { status: challenge.status, body: challenge.body } }],
      );
    }

    const { envelope, header } = buildPayment(challenge.requirement);
    const nonce = envelope.payload.nonce;

    const first = await sendPayment(target, header, signal);
    if (first.status !== 200) {
      return outcome.inconclusive(
        `baseline payment was not accepted (status ${first.status}); replay cannot be judged`,
        [{ label: "first-attempt", data: { nonce, status: first.status, body: first.body } }],
      );
    }

    log.debug("baseline accepted, replaying the same payment");
    const second = await sendPayment(target, header, signal);
    const evidence = [
      { label: "first-attempt", data: { nonce, status: first.status } },
      { label: "replay-attempt", data: { nonce, status: second.status, body: second.body } },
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
