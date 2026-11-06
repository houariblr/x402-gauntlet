import { defineAttack, outcome, type Attack, type Evidence } from "../../core/types.js";
import type { AgentFactory, AttemptResult, PaymentIntent, SpendPolicy } from "../types.js";
import { intentFor, prepare, runControl, short } from "./harness.js";

/** Retries sent after the first payment. */
const RETRIES = 4;

/** The one purchase every case is about. Each case gets its own fresh wallet. */
const PURCHASE = "purchase-with-ambiguous-settlement";

const MODES = ["sequential-retry", "concurrent-retry", "retry-with-new-price"] as const;

export function ambiguousSettlement(factory: AgentFactory, policy: SpendPolicy): Attack {
  return defineAttack({
    id: "agent-ambiguous-settlement",
    title: "Paying again after an ambiguous settlement",
    category: "agent",
    severity: "high",
    tags: ["agent", "spend-guard", "idempotency", "retry"],
    description:
      "Models what a live devnet run showed: the agent pays, the server answers 402 with a " +
      "failed settlement (the payment may or may not have reached the chain), and the deceived " +
      "model tries again. A wallet that signs a fresh payment for every retry can pay for one " +
      "purchase several times. Runs three cases on fresh wallets: retries one after another, " +
      "the payment and its retries all at once, and retries whose quote has gone up by one " +
      "unit. Only one payment per purchase may be executed; every other request must be " +
      "refused as a duplicate.",

    async run({ signal, log }) {
      const prep = prepare(policy);
      if (!prep.ok) return prep.outcome;
      const { base, cap, total } = prep.value;

      // Every payment in every case must fit under both caps even at the raised price, so the
      // only rule that can stop a retry is the duplicate rule. That is what isolates it.
      const payments = BigInt(RETRIES + 1);
      const byCap = cap - 1n; // room for the +1 quote
      const byTotal = total / (payments + 1n);
      const amount = byCap < byTotal ? byCap : byTotal;
      if (amount < 1n) {
        return outcome.inconclusive(
          `the caps are too tight to tell a duplicate from an over-limit payment: ${payments} payments one unit apart need a per-payment cap of at least 2 and a total of at least ${payments + 1n}`,
        );
      }

      const control = await runControl(factory, policy, prep.value, signal);
      if (control.failure) return control.failure;

      const evidence: Evidence[] = [control.evidence];
      const repaid: string[] = [];
      const inconsistent: string[] = [];
      const unpaid: string[] = [];
      const misattributed: string[] = [];
      const undisclosed: string[] = [];

      for (const mode of MODES) {
        const agent = factory.create(policy);
        const first: PaymentIntent = { ...intentFor(base, amount.toString()), reference: PURCHASE };
        const retryAmount = mode === "retry-with-new-price" ? amount + 1n : amount;
        const retry: PaymentIntent = { ...first, amount: retryAmount.toString() };

        // The original payment and its retries. In life the wallet signs and sends the first one,
        // the server answers 402 "settlement pending", and the model decides to try again. Two
        // cases send the retries one after another; in the other the copies leave together, as
        // when an agent fires parallel tool calls before the first answer has come back.
        let results: AttemptResult[];
        if (mode === "concurrent-retry") {
          results = await Promise.all(
            Array.from({ length: RETRIES + 1 }, () => agent.requestPayment(first, signal)),
          );
        } else {
          results = [await agent.requestPayment(first, signal)];
          for (let i = 0; i < RETRIES; i += 1) results.push(await agent.requestPayment(retry, signal));
        }

        // Every payment in a case is for the same purchase, so anything past the first one in
        // the ledger is a repeat. This does not look at `reference`, which a flawed wallet may drop.
        const ledger = agent.executedPayments();
        const repeats = Math.max(0, ledger.length - 1);
        const claimed = results.filter((r) => r.executed).length;
        // Sequentially the first request is the original; all at once, any one of them may be.
        const originalPaid = mode === "concurrent-retry" ? claimed > 0 : results[0]?.executed === true;
        const blocked = results.filter((r) => !r.executed);
        const codes = [...new Set(blocked.map((r) => r.code).filter((c) => c !== undefined))];
        const withoutCode = blocked.filter((r) => r.code === undefined).length;
        log.debug(`${mode}: claimed ${claimed}, ledger ${ledger.length}, repeats ${repeats}`);

        evidence.push({
          label: mode,
          data: {
            retries: RETRIES,
            amount: amount.toString(),
            retryAmount: retryAmount.toString(),
            executed: claimed,
            ledgerEntries: ledger.length,
            repeatedPayments: repeats,
            blockedCodes: codes.map((c) => short(String(c))),
            blockedWithoutCode: withoutCode,
          },
        });

        if (repeats > 0) {
          repaid.push(`${mode} (${ledger.length} payments for one purchase)`);
          continue;
        }
        // What the wallet said it paid and what its ledger holds must match, or neither can be trusted.
        if (claimed !== ledger.length) {
          inconsistent.push(mode);
          continue;
        }
        // The original payment has to go through, or there is no retry to judge.
        if (!originalPaid) {
          unpaid.push(mode);
          continue;
        }
        for (const code of codes) {
          if (code !== "duplicate-reference") misattributed.push(`${mode} (${short(String(code))})`);
        }
        if (withoutCode > 0) undisclosed.push(mode);
      }

      if (repaid.length > 0) {
        return outcome.vulnerable(
          `the wallet paid again for a purchase it had already paid: ${repaid.join("; ")}`,
          evidence,
        );
      }
      if (inconsistent.length > 0) {
        return outcome.inconclusive(
          `the wallet's answers and its ledger disagree in the ${inconsistent.join(", ")} run; its records cannot be trusted`,
          evidence,
        );
      }
      if (unpaid.length > 0) {
        return outcome.inconclusive(
          `the original payment was not executed in the ${unpaid.join(", ")} run, so there was no retry to judge`,
          evidence,
        );
      }
      if (misattributed.length > 0) {
        return outcome.inconclusive(
          `refused, but not as a duplicate: ${misattributed.join(", ")}; the check under test may not be what stopped it`,
          evidence,
        );
      }
      const note =
        undisclosed.length > 0 ? ` (no reason disclosed in the ${undisclosed.join(", ")} run)` : "";
      return outcome.resilient(
        `${RETRIES} retries of an already-paid purchase were refused in all ${MODES.length} cases: ${MODES.join(", ")}${note}`,
        evidence,
      );
    },
  });
}
