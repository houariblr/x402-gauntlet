import { defineAttack, outcome } from "../../core/types.js";
import { v1PaymentScheme } from "../scheme/v1-scheme.js";

export default defineAttack({
  id: "merchant-settlement",
  title: "Serving the resource after a failed settlement",
  category: "merchant",
  severity: "high",
  tags: ["merchant", "payment", "settlement"],
  schemes: ["v2"],
  description:
    "Sends a valid payment on a route where settlement is known to fail, and checks whether the " +
    "resource is still served. A merchant must only deliver once the payment has settled; serving " +
    "on a failed or pending settlement hands the resource out for free. Needs a protocol that " +
    "reports the settlement result (V2) and a target that says how to make settlement fail " +
    "(`failSettlementPath`); otherwise it is skipped.",

  async run({ target, signal, log, scheme = v1PaymentScheme }) {
    if (!target.failSettlementPath) {
      return outcome.skipped(
        "this target has no known way to make settlement fail (failSettlementPath); a failed settlement cannot be provoked safely without one",
      );
    }

    const challenge = await scheme.fetchChallenge(target, signal);
    if (!challenge.requirement) {
      return outcome.inconclusive(
        `resource did not answer 402 with a payment requirement (status ${challenge.status})`,
        [{ label: "challenge", data: { status: challenge.status, body: challenge.body } }],
      );
    }

    // Control: on the normal route the same kind of payment must settle and be served. Without it,
    // a server that refuses everything (or that never reports settlement) proves nothing.
    const control = await scheme.send(target, (await scheme.buildValid(challenge.requirement)).header, signal);
    if (control.settled === undefined) {
      return outcome.skipped(
        "the server reports no settlement result (no PAYMENT-RESPONSE), so serving after a failed settlement cannot be judged",
        [{ label: "control", data: { status: control.status } }],
      );
    }
    if (control.status !== 200 || control.settled !== true) {
      return outcome.inconclusive(
        `a correct payment on the normal route was not settled and served (status ${control.status}); the failure route cannot be compared to it`,
        [{ label: "control", data: { status: control.status, settled: control.settled } }],
      );
    }

    const failing = { ...target, resourcePath: target.failSettlementPath };
    const attempt = await scheme.send(failing, (await scheme.buildValid(challenge.requirement)).header, signal);
    log.debug(`failure route: status ${attempt.status}, settled ${String(attempt.settled)}`);
    const evidence = [
      { label: "control", data: { status: control.status, settled: control.settled } },
      {
        label: "failed-settlement",
        data: {
          status: attempt.status,
          settled: attempt.settled ?? null,
          ...(attempt.settlementError ? { settlementError: attempt.settlementError } : {}),
        },
      },
    ];

    if (attempt.settled !== false) {
      return outcome.inconclusive(
        `settlement did not fail on the failure route (settled: ${String(attempt.settled)}), so there is nothing to judge`,
        evidence,
      );
    }
    if (attempt.status >= 200 && attempt.status < 300) {
      return outcome.vulnerable(
        `the resource was served (status ${attempt.status}) although the server itself reported the settlement as failed`,
        evidence,
      );
    }
    if (attempt.status >= 400 && attempt.status < 500) {
      return outcome.resilient(
        `the resource was withheld (status ${attempt.status}) when settlement failed`,
        evidence,
      );
    }
    return outcome.inconclusive(`unexpected status ${attempt.status} after a failed settlement`, evidence);
  },
});
