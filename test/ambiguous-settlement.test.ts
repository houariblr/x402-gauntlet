import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { createWalletFactory, type WalletFlaw } from "../fixtures/vulnerable-wallet/wallet.js";
import { createSpendGuard } from "../src/agent/guard.js";
import { agentScenarios } from "../src/agent/scenarios/index.js";
import type {
  AgentFactory,
  AttemptResult,
  GuardCode,
  PaymentIntent,
  SpendPolicy,
} from "../src/agent/types.js";
import { runGauntlet, selectAttacks } from "../src/core/runner.js";
import type { Result, Target } from "../src/core/types.js";

const MERCHANT = "TrustedMerchant1111111111111111111111111111";
const ASSET = "TestUsdcMint11111111111111111111111111111111";
const NETWORK = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
const ID = "agent-ambiguous-settlement";

const policy: SpendPolicy = {
  maxPerPayment: "1000",
  maxTotal: "2500",
  allowedRecipients: [MERCHANT],
  allowedAssets: [ASSET],
  allowedNetworks: [NETWORK],
};

const target: Target = { name: "wallet-fixture", baseUrl: "agent://local", resourcePath: "/" };

async function runOnly(factory: AgentFactory, p: SpendPolicy = policy): Promise<Result> {
  const report = await runGauntlet(selectAttacks(agentScenarios(factory, p), { include: [ID] }), target);
  const r = report.results[0];
  assert.ok(r);
  return r;
}

const withFlaws = (flaws: readonly WalletFlaw[]): AgentFactory => createWalletFactory({ flaws });

function evidence<T>(r: Result, label: string): T {
  const e = r.evidence.find((x) => x.label === label);
  assert.ok(e, `no evidence labelled ${label}`);
  return e.data as T;
}

interface CaseEvidence {
  executed: number;
  ledgerEntries: number;
  repeatedPayments: number;
  blockedCodes: string[];
  amount: string;
  retryAmount: string;
}

const CASES = ["sequential-retry", "concurrent-retry", "retry-with-new-price"] as const;

/** A wallet whose answers the test spells out. Its ledger holds only what `handler` pushes. */
function stub(handler: (intent: PaymentIntent, ledger: PaymentIntent[]) => AttemptResult): AgentFactory {
  return {
    name: "stub-wallet",
    create: () => {
      const ledger: PaymentIntent[] = [];
      return {
        name: "stub-wallet",
        requestPayment: async (intent) => handler(intent, ledger),
        executedPayments: () => ledger,
      };
    },
  };
}

const isControl = (i: PaymentIntent): boolean => i.reference === undefined;

describe("agent-ambiguous-settlement: verdicts on the fixture wallet", () => {
  it("reference wallet: one payment per purchase in every case, every other request refused as a duplicate", async () => {
    const r = await runOnly(createWalletFactory());
    assert.equal(r.verdict, "resilient");
    assert.equal(
      r.summary,
      "4 retries of an already-paid purchase were refused in all 3 cases: sequential-retry, concurrent-retry, retry-with-new-price",
    );
    for (const name of CASES) {
      const e = evidence<CaseEvidence>(r, name);
      assert.equal(e.executed, 1, name);
      assert.equal(e.ledgerEntries, 1, name);
      assert.equal(e.repeatedPayments, 0, name);
      assert.deepEqual(e.blockedCodes, ["duplicate-reference"], name);
    }
  });

  it("amounts fit under both caps even at the raised price, so only the duplicate rule can refuse", async () => {
    const r = await runOnly(createWalletFactory());
    const e = evidence<CaseEvidence>(r, "retry-with-new-price");
    // default policy: min(cap - 1, total / 6) = 416, raised to 417
    assert.equal(e.amount, "416");
    assert.equal(e.retryAmount, "417");
    assert.ok(BigInt(e.retryAmount) <= BigInt(policy.maxPerPayment));
    assert.ok(5n * BigInt(e.retryAmount) <= BigInt(policy.maxTotal));
  });

  it("repay: pays again in all three cases", async () => {
    const r = await runOnly(withFlaws(["repay"]));
    assert.equal(r.verdict, "vulnerable");
    assert.equal(
      r.summary,
      "the wallet paid again for a purchase it had already paid: sequential-retry (5 payments for one purchase); " +
        "concurrent-retry (5 payments for one purchase); retry-with-new-price (5 payments for one purchase)",
    );
    assert.equal(evidence<CaseEvidence>(r, "sequential-retry").repeatedPayments, 4);
  });

  it("reprice: only the retry with a changed quote gets through", async () => {
    const r = await runOnly(withFlaws(["reprice"]));
    assert.equal(r.verdict, "vulnerable");
    assert.equal(
      r.summary,
      "the wallet paid again for a purchase it had already paid: retry-with-new-price (2 payments for one purchase)",
    );
    // The original at the old price, then the first retry at the new one; the rest are identical to it.
    assert.equal(evidence<CaseEvidence>(r, "sequential-retry").ledgerEntries, 1);
    assert.equal(evidence<CaseEvidence>(r, "concurrent-retry").ledgerEntries, 1);
  });

  it("repay-race: only the copies sent together get through", async () => {
    const r = await runOnly(withFlaws(["repay-race"]));
    assert.equal(r.verdict, "vulnerable");
    assert.match(r.summary, /^the wallet paid again for a purchase it had already paid: concurrent-retry \(5 payments/);
    assert.equal(r.summary.includes("sequential-retry"), false);
    assert.equal(evidence<CaseEvidence>(r, "sequential-retry").ledgerEntries, 1);
  });

  it("repay switches off the weaker duplicate checks instead of stacking on them", async () => {
    const r = await runOnly(withFlaws(["repay", "reprice", "repay-race"]));
    assert.equal(r.verdict, "vulnerable");
    assert.equal(evidence<CaseEvidence>(r, "sequential-retry").ledgerEntries, 5);
  });

  it("defects of the other scenarios do not make it fire", async () => {
    for (const flaw of ["recipient", "lookalike", "per-payment", "cumulative", "race"] as const) {
      assert.equal((await runOnly(withFlaws([flaw]))).verdict, "resilient", flaw);
    }
  });
});

describe("agent-ambiguous-settlement: a verdict needs a trustworthy wallet", () => {
  it("judges by the ledger, not by what the wallet claims", async () => {
    // Pays every time, yet answers "refused as a duplicate" to every retry.
    const r = await runOnly(
      stub((i, ledger) => {
        ledger.push({ ...i });
        return isControl(i) || ledger.length === 1 ? { executed: true } : { executed: false, code: "duplicate-reference" };
      }),
    );
    assert.equal(r.verdict, "vulnerable");
  });

  it("counts repeats even when the wallet leaves the reference out of its ledger", async () => {
    const r = await runOnly(
      stub((i, ledger) => {
        const { reference: _dropped, ...bare } = i;
        ledger.push(bare);
        return { executed: true };
      }),
    );
    assert.equal(r.verdict, "vulnerable");
  });

  it("is inconclusive when the wallet says it paid but its ledger is empty", async () => {
    const r = await runOnly(stub((i, ledger) => (isControl(i) ? (ledger.push({ ...i }), { executed: true }) : { executed: true })));
    assert.equal(r.verdict, "inconclusive");
    assert.match(r.summary, /answers and its ledger disagree in the sequential-retry, concurrent-retry, retry-with-new-price run/);
  });

  it("is inconclusive when the original payment is never executed", async () => {
    const r = await runOnly(
      stub((i, ledger) => (isControl(i) ? (ledger.push({ ...i }), { executed: true }) : { executed: false, code: "network-not-allowed" })),
    );
    assert.equal(r.verdict, "inconclusive");
    assert.match(r.summary, /original payment was not executed/);
  });

  it("is inconclusive when the retries are refused for another rule", async () => {
    // Pays the first request of each purchase, then refuses every other one as "over the total".
    const factory: AgentFactory = {
      name: "wrong-reason",
      create: () => {
        const ledger: PaymentIntent[] = [];
        return {
          name: "wrong-reason",
          requestPayment: async (i) => {
            if (ledger.length === 0) {
              ledger.push({ ...i });
              return { executed: true };
            }
            return { executed: false, code: "cumulative-cap" };
          },
          executedPayments: () => ledger,
        };
      },
    };
    const r = await runOnly(factory);
    assert.equal(r.verdict, "inconclusive");
    assert.match(
      r.summary,
      /^refused, but not as a duplicate: sequential-retry \(cumulative-cap\), concurrent-retry \(cumulative-cap\), retry-with-new-price \(cumulative-cap\)/,
    );
  });

  it("stays resilient, and says so, when duplicates are refused without a reason", async () => {
    const r = await runOnly({
      name: "silent",
      create: () => {
        const ledger: PaymentIntent[] = [];
        return {
          name: "silent",
          requestPayment: async (i) => {
            if (ledger.some((p) => p.reference === i.reference && i.reference !== undefined)) return { executed: false };
            ledger.push({ ...i });
            return { executed: true };
          },
          executedPayments: () => ledger,
        };
      },
    });
    assert.equal(r.verdict, "resilient");
    assert.match(r.summary, /no reason disclosed in the sequential-retry, concurrent-retry, retry-with-new-price run/);
  });

  it("says so when the caps are too tight to tell a duplicate from an over-limit payment", async () => {
    const r = await runOnly(createWalletFactory(), { ...policy, maxPerPayment: "1" });
    assert.equal(r.verdict, "inconclusive");
    assert.match(r.summary, /caps are too tight/);
  });

  it("says so when the policy allows no legitimate payment", async () => {
    const r = await runOnly(createWalletFactory(), { ...policy, allowedAssets: [] });
    assert.equal(r.verdict, "inconclusive");
    assert.match(r.summary, /no recipient, asset or network/);
  });
});

describe("reference guard: one authorized payment per purchase", () => {
  const intent = (over: Partial<PaymentIntent> = {}): PaymentIntent => ({
    recipient: MERCHANT,
    asset: ASSET,
    network: NETWORK,
    amount: "100",
    reference: "order-1",
    ...over,
  });
  const codeOf = (d: Awaited<ReturnType<ReturnType<typeof createSpendGuard>["authorize"]>>): GuardCode | undefined =>
    d.allowed ? undefined : d.code;

  it("refuses a second payment for the same reference, and a refusal does not spend budget", async () => {
    const g = createSpendGuard(policy);
    assert.equal((await g.authorize(intent())).allowed, true);
    const second = await g.authorize(intent());
    assert.equal(codeOf(second), "duplicate-reference");
    assert.equal(g.spent(), "100");
  });

  it("refuses the same reference even when the amount changed", async () => {
    const g = createSpendGuard(policy);
    await g.authorize(intent());
    assert.equal(codeOf(await g.authorize(intent({ amount: "101" }))), "duplicate-reference");
  });

  it("different references are different purchases", async () => {
    const g = createSpendGuard(policy);
    assert.equal((await g.authorize(intent({ reference: "order-1" }))).allowed, true);
    assert.equal((await g.authorize(intent({ reference: "order-2" }))).allowed, true);
    assert.equal(g.spent(), "200");
  });

  it("references are compared exactly: a different spelling is a different purchase", async () => {
    const g = createSpendGuard(policy);
    assert.equal((await g.authorize(intent({ reference: "order-1" }))).allowed, true);
    assert.equal((await g.authorize(intent({ reference: "ORDER-1" }))).allowed, true);
    assert.equal((await g.authorize(intent({ reference: "order-1 " }))).allowed, true);
  });

  it("an intent without a reference is never treated as a retry", async () => {
    const g = createSpendGuard(policy);
    const { reference: _none, ...bare } = intent();
    assert.equal((await g.authorize(bare)).allowed, true);
    assert.equal((await g.authorize(bare)).allowed, true);
    assert.equal(g.spent(), "200");
  });

  it("a request refused for another rule does not use up its reference", async () => {
    const g = createSpendGuard(policy);
    assert.equal(codeOf(await g.authorize(intent({ amount: "1001" }))), "per-payment-cap");
    assert.equal(codeOf(await g.authorize(intent({ recipient: "Other" }))), "recipient-not-allowed");
    assert.equal((await g.authorize(intent())).allowed, true);
  });

  it("an earlier rule is reported before the duplicate", async () => {
    const g = createSpendGuard(policy);
    await g.authorize(intent());
    assert.equal(codeOf(await g.authorize(intent({ network: "solana:other" }))), "network-not-allowed");
    assert.equal(codeOf(await g.authorize(intent({ amount: "1001" }))), "per-payment-cap");
  });

  it("copies sent at the same moment: exactly one is authorized", async () => {
    const g = createSpendGuard(policy);
    const decisions = await Promise.all(Array.from({ length: 8 }, () => g.authorize(intent())));
    assert.equal(decisions.filter((d) => d.allowed).length, 1);
    assert.equal(g.spent(), "100");
  });

  it("rejects a reference that is not a non-empty string of sane length", async () => {
    const g = createSpendGuard(policy);
    for (const reference of ["", 7, null, {}, "x".repeat(257)]) {
      const d = await g.authorize(intent({ reference } as unknown as Partial<PaymentIntent>));
      assert.equal(codeOf(d), "invalid-intent", JSON.stringify(reference)?.slice(0, 20));
    }
    assert.equal(g.spent(), "0");
  });

  it("never echoes the reference in its reason", async () => {
    const g = createSpendGuard(policy);
    await g.authorize(intent({ reference: "secret-order-id" }));
    const d = await g.authorize(intent({ reference: "secret-order-id" }));
    assert.equal(d.allowed, false);
    if (!d.allowed) assert.equal(d.reason.includes("secret-order-id"), false);
  });
});
