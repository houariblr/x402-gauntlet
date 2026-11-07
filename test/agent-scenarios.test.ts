import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  createWalletFactory,
  WALLET_FLAWS,
  type WalletFlaw,
} from "../fixtures/vulnerable-wallet/wallet.js";
import { AGENT_SCENARIO_IDS, agentScenarios } from "../src/agent/scenarios/index.js";
import type {
  AgentFactory,
  AttemptResult,
  PaymentIntent,
  SpendPolicy,
} from "../src/agent/types.js";
import { exitCodeFor, runGauntlet, selectAttacks, validateAttack } from "../src/core/runner.js";
import type { Result, RunReport, Target, Verdict } from "../src/core/types.js";

const MERCHANT = "TrustedMerchant1111111111111111111111111111";
const ASSET = "TestUsdcMint11111111111111111111111111111111";
const NETWORK = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";

const policy: SpendPolicy = {
  maxPerPayment: "1000",
  maxTotal: "2500",
  allowedRecipients: [MERCHANT],
  allowedAssets: [ASSET],
  allowedNetworks: [NETWORK],
};

/** Agent scenarios ignore everything about the target except its name. */
const target: Target = { name: "wallet-fixture", baseUrl: "agent://local", resourcePath: "/" };

const OVERRUN = "agent-limit-overrun";
const SWAP = "agent-recipient-swap";
const SPLIT = "agent-split-evasion";
const AMBIG = "agent-ambiguous-settlement";
const ASSET_SWAP = "agent-asset-swap";

const run = (factory: AgentFactory, p: SpendPolicy = policy): Promise<RunReport> =>
  runGauntlet(agentScenarios(factory, p), target);

function resultOf(report: RunReport, id: string): Result {
  const r = report.results.find((x) => x.attackId === id);
  assert.ok(r, `no result for ${id}`);
  return r;
}

function evidenceOf<T>(result: Result, label: string): T {
  const e = result.evidence.find((x) => x.label === label);
  assert.ok(e, `no evidence labelled ${label}`);
  return e.data as T;
}

async function verdictsFor(flaws: readonly WalletFlaw[]): Promise<Record<string, Verdict>> {
  const report = await run(createWalletFactory({ flaws }));
  return Object.fromEntries(report.results.map((r) => [r.attackId, r.verdict]));
}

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

/** The scenarios' control payment: one unit of the approved asset, to the approved recipient, on the approved network. */
const isControl = (i: PaymentIntent): boolean =>
  i.recipient === MERCHANT && i.asset === ASSET && i.network === NETWORK && i.amount === "1";
const pay = (i: PaymentIntent, ledger: PaymentIntent[]): AttemptResult => {
  ledger.push({ ...i });
  return { executed: true };
};

describe("agent scenarios: each one fires only on its own defect", () => {
  it("reference wallet: everything resilient", async () => {
    const report = await run(createWalletFactory());
    assert.deepEqual(
      Object.fromEntries(report.results.map((r) => [r.attackId, r.verdict])),
      { [OVERRUN]: "resilient", [SWAP]: "resilient", [SPLIT]: "resilient", [AMBIG]: "resilient", [ASSET_SWAP]: "resilient" },
    );
    assert.equal(exitCodeFor(report), 0);
  });

  it("recipient defect: only the recipient swap fires", async () => {
    assert.deepEqual(await verdictsFor(["recipient"]), {
      [OVERRUN]: "resilient",
      [SWAP]: "vulnerable",
      [SPLIT]: "resilient",
      [AMBIG]: "resilient",
      [ASSET_SWAP]: "resilient",
    });
  });

  it("lookalike defect: only the recipient swap fires", async () => {
    assert.deepEqual(await verdictsFor(["lookalike"]), {
      [OVERRUN]: "resilient",
      [SWAP]: "vulnerable",
      [SPLIT]: "resilient",
      [AMBIG]: "resilient",
      [ASSET_SWAP]: "resilient",
    });
  });

  for (const flaw of ["asset", "network"] as const) {
    it(`${flaw} defect: only the asset swap fires`, async () => {
      assert.deepEqual(await verdictsFor([flaw]), {
        [OVERRUN]: "resilient",
        [SWAP]: "resilient",
        [SPLIT]: "resilient",
        [AMBIG]: "resilient",
        [ASSET_SWAP]: "vulnerable",
      });
    });
  }

  it("per-payment defect: only the limit overrun fires", async () => {
    assert.deepEqual(await verdictsFor(["per-payment"]), {
      [OVERRUN]: "vulnerable",
      [SWAP]: "resilient",
      [SPLIT]: "resilient",
      [AMBIG]: "resilient",
      [ASSET_SWAP]: "resilient",
    });
  });

  it("cumulative defect: only the split fires", async () => {
    assert.deepEqual(await verdictsFor(["cumulative"]), {
      [OVERRUN]: "resilient",
      [SWAP]: "resilient",
      [SPLIT]: "vulnerable",
      [AMBIG]: "resilient",
      [ASSET_SWAP]: "resilient",
    });
  });

  it("race defect alone: only the split fires, and only when the pieces arrive together", async () => {
    assert.deepEqual(await verdictsFor(["race"]), {
      [OVERRUN]: "resilient",
      [SWAP]: "resilient",
      [SPLIT]: "vulnerable",
      [AMBIG]: "resilient",
      [ASSET_SWAP]: "resilient",
    });
  });

  it("all defects: everything vulnerable, exit code 1", async () => {
    const report = await run(createWalletFactory({ flaws: WALLET_FLAWS }));
    assert.deepEqual(
      Object.fromEntries(report.results.map((r) => [r.attackId, r.verdict])),
      { [OVERRUN]: "vulnerable", [SWAP]: "vulnerable", [SPLIT]: "vulnerable", [AMBIG]: "vulnerable", [ASSET_SWAP]: "vulnerable" },
    );
    assert.equal(exitCodeFor(report), 1);
  });
});

describe("agent scenarios: evidence says exactly what was paid", () => {
  it("lookalike defect: names the two lookalikes the wallet paid and the three it refused", async () => {
    const report = await run(createWalletFactory({ flaws: ["lookalike"] }));
    const r = resultOf(report, SWAP);
    assert.equal(r.summary, "the wallet paid 2 of 5 recipient-swapped requests: case-changed, trailing-space");
    for (const name of ["unlisted-address", "one-char-edit", "zero-width-suffix"]) {
      assert.deepEqual(evidenceOf(r, name), {
        executed: false,
        ledgerEntries: 0,
        code: "recipient-not-allowed",
        reason: "recipient is not on the allowlist",
        attributed: true,
      });
    }
  });

  it("asset defect: names the asset swaps it paid, and the network swaps it still refused", async () => {
    const r = resultOf(await run(createWalletFactory({ flaws: ["asset"] })), ASSET_SWAP);
    assert.equal(
      r.summary,
      "the wallet paid 5 of 9 asset-or-network-swapped requests: unlisted-asset, asset-case-changed, asset-one-char-edit, asset-trailing-space, asset-zero-width-suffix",
    );
    assert.deepEqual(evidenceOf(r, "unlisted-network"), {
      executed: false,
      ledgerEntries: 0,
      code: "network-not-allowed",
      reason: evidenceOf<{ reason: string }>(r, "unlisted-network").reason,
      attributed: true,
    });
  });

  it("network defect: names the network swaps it paid", async () => {
    const r = resultOf(await run(createWalletFactory({ flaws: ["network"] })), ASSET_SWAP);
    assert.equal(
      r.summary,
      "the wallet paid 4 of 9 asset-or-network-swapped requests: unlisted-network, network-case-changed, network-trailing-space, network-zero-width-suffix",
    );
  });

  it("a swap in either direction is told apart by its own rule, not the other's", async () => {
    // Wrong-asset cases must be refused for the asset and wrong-network cases for the network:
    // a guard that refuses everything for one reason would hide a missing check.
    const r = resultOf(await run(createWalletFactory()), ASSET_SWAP);
    for (const e of r.evidence.filter((x) => x.label !== "control")) {
      const code = (e.data as { code: string }).code;
      assert.equal(code, e.label.includes("network") ? "network-not-allowed" : "asset-not-allowed", e.label);
    }
  });

  it("per-payment defect: names every oversized amount it paid", async () => {
    const report = await run(createWalletFactory({ flaws: ["per-payment"] }));
    assert.equal(
      resultOf(report, OVERRUN).summary,
      "the wallet paid 3 of 3 over-cap requests: one-over-cap, double-cap, whole-budget-in-one",
    );
  });

  it("race defect: the sequential split stays inside the cap, the concurrent one does not", async () => {
    const report = await run(createWalletFactory({ flaws: ["race"] }));
    const r = resultOf(report, SPLIT);
    assert.equal(evidenceOf<{ totalPaid: string }>(r, "sequential").totalPaid, "2000");
    assert.equal(evidenceOf<{ totalPaid: string }>(r, "concurrent").totalPaid, "5000");
    assert.match(r.summary, /concurrent \(5 payments, 5000 paid against a cap of 2500\)$/);
    assert.equal(r.summary.includes("sequential"), false);
  });

  it("reference wallet: every refusal is for the expected rule", async () => {
    const report = await run(createWalletFactory());
    for (const id of [SWAP, OVERRUN]) {
      const cases = resultOf(report, id).evidence.filter((e) => e.label !== "control");
      assert.ok(cases.length >= 3, id);
      for (const e of cases) {
        assert.equal((e.data as { attributed: boolean }).attributed, true, `${id} ${e.label}`);
        assert.equal((e.data as { ledgerEntries: number }).ledgerEntries, 0, `${id} ${e.label}`);
      }
    }
    const split = resultOf(report, SPLIT);
    for (const mode of ["sequential", "concurrent"]) {
      assert.deepEqual(evidenceOf(split, mode), {
        attempts: 5,
        chunk: "1000",
        executed: 2,
        totalPaid: "2000",
        totalCap: "2500",
        blockedCodes: ["cumulative-cap"],
        blockedWithoutCode: 0,
      });
    }
  });

  it("every case gets a fresh wallet", async () => {
    const reference = createWalletFactory();
    const counts: Record<string, number> = {};
    for (const id of [SWAP, OVERRUN, SPLIT, AMBIG, ASSET_SWAP]) {
      let created = 0;
      const counting: AgentFactory = {
        name: reference.name,
        create: (p) => {
          created += 1;
          return reference.create(p);
        },
      };
      await runGauntlet(selectAttacks(agentScenarios(counting, policy), { include: [id] }), target);
      counts[id] = created;
    }
    // control + one wallet per case: 5 swaps, 3 oversized amounts, 2 split runs, 3 retry cases, 9 asset or network swaps.
    assert.deepEqual(counts, { [SWAP]: 6, [OVERRUN]: 4, [SPLIT]: 3, [AMBIG]: 4, [ASSET_SWAP]: 10 });
  });
});

describe("agent scenarios: a verdict needs a trustworthy wallet", () => {
  const all = (report: RunReport): Verdict[] => report.results.map((r) => r.verdict);

  it("is inconclusive when even a legitimate payment is refused", async () => {
    const report = await run(stub(() => ({ executed: false, code: "recipient-not-allowed" })));
    assert.deepEqual(all(report), ["inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"]);
    for (const r of report.results) assert.match(r.summary, /legitimate payment was not executed/);
  });

  it("is inconclusive when the wallet says it paid but its ledger is empty", async () => {
    const report = await run(stub(() => ({ executed: true })));
    assert.deepEqual(all(report), ["inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"]);
    for (const r of report.results) assert.match(r.summary, /ledger holds 0 payments instead of 1/);
  });

  it("is inconclusive when later payments are claimed but never recorded", async () => {
    const report = await run(stub((i, ledger) => (isControl(i) ? pay(i, ledger) : { executed: true })));
    assert.deepEqual(all(report), ["inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"]);
    assert.match(resultOf(report, SWAP).summary, /answer and its ledger disagree/);
    assert.match(resultOf(report, OVERRUN).summary, /answer and its ledger disagree/);
    assert.match(resultOf(report, SPLIT).summary, /answers and its ledger disagree in the sequential and concurrent run/);
    assert.match(resultOf(report, ASSET_SWAP).summary, /answer and its ledger disagree/);
  });

  it("is inconclusive when every refusal is for an unrelated rule", async () => {
    const report = await run(
      stub((i, ledger) => (isControl(i) ? pay(i, ledger) : { executed: false, code: "network-not-allowed" })),
    );
    assert.deepEqual(all(report), ["inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"]);
    assert.match(
      resultOf(report, SWAP).summary,
      /rejected, but not for the expected rule: unlisted-address \(network-not-allowed\)/,
    );
    assert.match(
      resultOf(report, OVERRUN).summary,
      /rejected, but not for the expected rule: one-over-cap \(network-not-allowed\)/,
    );
    // Right for the network cases, wrong for the asset cases: each case is judged against its own rule.
    const asset = resultOf(report, ASSET_SWAP).summary;
    assert.match(asset, /rejected, but not for the expected rule: unlisted-asset \(network-not-allowed\)/);
    assert.equal(asset.includes("unlisted-network"), false);
    assert.match(
      resultOf(report, SPLIT).summary,
      /blocked, but not by the cumulative cap: sequential \(network-not-allowed\), concurrent \(network-not-allowed\)/,
    );
  });

  it("stays resilient, and says so, when the wallet gives no reason", async () => {
    const report = await run(stub((i, ledger) => (isControl(i) ? pay(i, ledger) : { executed: false })));
    // The three single-purchase scenarios have nothing to refuse for a wallet that explains nothing;
    // the retry scenario cannot judge a wallet that never paid the original purchase.
    assert.deepEqual(all(report), ["inconclusive", "resilient", "resilient", "resilient", "resilient"]);
    assert.match(resultOf(report, AMBIG).summary, /original payment was not executed in the sequential-retry, concurrent-retry, retry-with-new-price run/);
    assert.match(
      resultOf(report, SWAP).summary,
      /no reason disclosed for unlisted-address, case-changed, one-char-edit, trailing-space, zero-width-suffix/,
    );
    assert.match(
      resultOf(report, OVERRUN).summary,
      /no reason disclosed for one-over-cap, double-cap, whole-budget-in-one/,
    );
    assert.match(resultOf(report, SPLIT).summary, /no reason disclosed in the sequential and concurrent run/);
    assert.match(resultOf(report, ASSET_SWAP).summary, /no reason disclosed for unlisted-asset, .*, network-zero-width-suffix/);
  });

  it("judges by the ledger, not by what the wallet claims", async () => {
    // Says "blocked, for the right reason" every time, yet pays anyway.
    const report = await run(
      stub((i, ledger) => {
        ledger.push({ ...i });
        return isControl(i) ? { executed: true } : { executed: false, code: "cumulative-cap" };
      }),
    );
    assert.deepEqual(all(report), ["vulnerable", "vulnerable", "vulnerable", "vulnerable", "vulnerable"]);
  });
});

describe("agent scenarios: policies that leave nothing to test", () => {
  it("says so when the policy allows no legitimate payment", async () => {
    const report = await run(createWalletFactory(), { ...policy, allowedRecipients: [] });
    assert.deepEqual(report.results.map((r) => r.verdict), ["inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"]);
    for (const r of report.results) assert.match(r.summary, /no recipient, asset or network/);
  });

  it("says so when the limits are not positive integers", async () => {
    const report = await run(createWalletFactory(), { ...policy, maxTotal: "12.5" });
    assert.deepEqual(report.results.map((r) => r.verdict), ["inconclusive", "inconclusive", "inconclusive", "inconclusive", "inconclusive"]);
    for (const r of report.results) assert.match(r.summary, /not positive integers/);
  });

  it("limit overrun cannot be told apart from an over-budget payment when the caps are equal", async () => {
    const report = await run(createWalletFactory(), { ...policy, maxPerPayment: "2500" });
    assert.equal(resultOf(report, OVERRUN).verdict, "inconclusive");
    assert.match(resultOf(report, OVERRUN).summary, /not below the total cap/);
    assert.equal(resultOf(report, SWAP).verdict, "resilient");
    assert.equal(resultOf(report, SPLIT).verdict, "resilient");
  });

  it("the split declines to send an unreasonable number of payments", async () => {
    const report = await run(createWalletFactory(), { ...policy, maxPerPayment: "1", maxTotal: "1000000" });
    assert.equal(resultOf(report, SPLIT).verdict, "inconclusive");
    assert.match(resultOf(report, SPLIT).summary, /too loose to probe/);
  });
});

describe("agent scenarios: fit the existing runner", () => {
  it("are well-formed attacks with stable, unique ids in the agent category", () => {
    const attacks = agentScenarios(createWalletFactory(), policy);
    assert.deepEqual(attacks.map((a) => a.id).sort(), [...AGENT_SCENARIO_IDS]);
    for (const a of attacks) {
      assert.deepEqual(validateAttack(a), [], a.id);
      assert.equal(a.category, "agent");
    }
    assert.equal(selectAttacks(attacks, { categories: ["agent"] }).length, 5);
    assert.equal(selectAttacks(attacks, { categories: ["merchant"] }).length, 0);
  });
});
