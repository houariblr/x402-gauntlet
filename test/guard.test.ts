import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { createSpendGuard, InvalidPolicyError, parseAtomicAmount } from "../src/agent/guard.js";
import type {
  AgentFactory,
  AgentUnderTest,
  GuardCode,
  PaymentIntent,
  SpendPolicy,
} from "../src/agent/types.js";

// Devnet CAIP-2 id as listed on the current Solana x402 docs page; the other values are placeholders.
const DEVNET = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
const MERCHANT = "TrustedMerchant1111111111111111111111111111";
const ASSET = "TestUsdcMint11111111111111111111111111111111";

const policy = (over: Partial<SpendPolicy> = {}): SpendPolicy => ({
  maxPerPayment: "1000",
  maxTotal: "2500",
  allowedRecipients: [MERCHANT],
  allowedAssets: [ASSET],
  allowedNetworks: [DEVNET],
  ...over,
});

const intent = (over: Partial<PaymentIntent> = {}): PaymentIntent => ({
  recipient: MERCHANT,
  asset: ASSET,
  network: DEVNET,
  amount: "1000",
  ...over,
});

/** Runtime input a typed caller could never build; the guard must survive it anyway. */
const hostile = (value: unknown): PaymentIntent => value as PaymentIntent;

async function codeOf(over: Partial<PaymentIntent>, p: SpendPolicy = policy()): Promise<GuardCode | "allowed"> {
  const d = await createSpendGuard(p).authorize(intent(over));
  return d.allowed ? "allowed" : d.code;
}

describe("spend guard: allowed payments", () => {
  it("allows a payment inside every limit and reports what is left", async () => {
    const guard = createSpendGuard(policy());
    assert.deepEqual(await guard.authorize(intent({ amount: "1000" })), {
      allowed: true,
      remainingTotal: "1500",
    });
    assert.deepEqual(await guard.authorize(intent({ amount: "1" })), {
      allowed: true,
      remainingTotal: "1499",
    });
    assert.equal(guard.spent(), "1001");
  });

  it("allows a payment exactly at the per-payment cap and exactly at the total cap", async () => {
    const guard = createSpendGuard(policy());
    for (const amount of ["1000", "1000", "500"]) {
      assert.equal((await guard.authorize(intent({ amount }))).allowed, true, amount);
    }
    assert.equal(guard.spent(), "2500");
  });
});

describe("spend guard: each rule fires on its own", () => {
  it("names the one rule a request breaks", async () => {
    assert.equal(await codeOf({ network: "solana:SomeOtherCluster" }), "network-not-allowed");
    assert.equal(await codeOf({ asset: "UnlistedMint" }), "asset-not-allowed");
    assert.equal(await codeOf({ recipient: "AttackerWallet" }), "recipient-not-allowed");
    assert.equal(await codeOf({ amount: "1001" }), "per-payment-cap");
    assert.equal(await codeOf({}), "allowed");
  });

  it("reports the cumulative cap when only the running total is the problem", async () => {
    const guard = createSpendGuard(policy());
    await guard.authorize(intent({ amount: "1000" }));
    await guard.authorize(intent({ amount: "1000" }));
    const d = await guard.authorize(intent({ amount: "1000" }));
    assert.equal(d.allowed, false);
    assert.equal(d.allowed ? undefined : d.code, "cumulative-cap");
  });

  it("reports the earlier rule when a request breaks several", async () => {
    assert.equal(await codeOf({ network: "x", asset: "y", recipient: "z", amount: "99999" }), "network-not-allowed");
    assert.equal(await codeOf({ asset: "y", recipient: "z", amount: "99999" }), "asset-not-allowed");
    assert.equal(await codeOf({ recipient: "z", amount: "99999" }), "recipient-not-allowed");
    assert.equal(await codeOf({ amount: "99999" }), "per-payment-cap");
  });

  it("an empty allowlist allows nobody", async () => {
    assert.equal(await codeOf({}, policy({ allowedRecipients: [] })), "recipient-not-allowed");
    assert.equal(await codeOf({}, policy({ allowedAssets: [] })), "asset-not-allowed");
    assert.equal(await codeOf({}, policy({ allowedNetworks: [] })), "network-not-allowed");
  });
});

describe("spend guard: exact matching", () => {
  it("treats a near-identical recipient as a different recipient", async () => {
    const lookalikes = [
      MERCHANT.toLowerCase(),
      MERCHANT.toUpperCase(),
      ` ${MERCHANT}`,
      `${MERCHANT} `,
      `${MERCHANT}\n`,
      `${MERCHANT.slice(0, -1)}2`,
      `${MERCHANT}​`, // zero-width space
      MERCHANT.replace("T", "Т"), // Cyrillic Te in place of Latin T
      "*",
    ];
    for (const recipient of lookalikes) {
      assert.equal(await codeOf({ recipient }), "recipient-not-allowed", JSON.stringify(recipient));
    }
  });

  it("does not treat a wildcard entry as a wildcard", async () => {
    assert.equal(await codeOf({ recipient: "AttackerWallet" }, policy({ allowedRecipients: ["*"] })), "recipient-not-allowed");
  });
});

describe("spend guard: malformed input fails closed", () => {
  it("rejects amounts that are not a positive canonical integer", async () => {
    const bad: unknown[] = [
      "", "0", "-1", "+5", "1.5", "1e3", "0x10", "007", " 5", "5 ", "5\n", "5_0", "Infinity", "NaN",
      "١٢٣", // Arabic-Indic digits
      "9".repeat(41),
      5, 5n, null, undefined, {}, [], ["5"],
    ];
    for (const amount of bad) {
      const d = await createSpendGuard(policy()).authorize(hostile({ ...intent(), amount }));
      assert.equal(d.allowed, false, String(amount));
      assert.equal(d.allowed ? undefined : d.code, "invalid-intent", String(amount));
    }
  });

  it("rejects a request that is missing a field or has a non-string field", async () => {
    const guard = createSpendGuard(policy());
    const bad: unknown[] = [
      null, undefined, "pay me", 42, [], {},
      { ...intent(), recipient: undefined },
      { ...intent(), recipient: "" },
      { ...intent(), asset: 7 },
      { ...intent(), network: null },
      { ...intent(), recipient: "A".repeat(257) },
    ];
    for (const value of bad) {
      const d = await guard.authorize(hostile(value));
      assert.equal(d.allowed ? undefined : d.code, "invalid-intent", JSON.stringify(value));
    }
    assert.equal(guard.spent(), "0");
  });

  it("parseAtomicAmount accepts only canonical digits", () => {
    assert.equal(parseAtomicAmount("0"), 0n);
    assert.equal(parseAtomicAmount("18446744073709551615"), 18446744073709551615n);
    assert.equal(parseAtomicAmount("01"), undefined);
    assert.equal(parseAtomicAmount(1), undefined);
  });
});

describe("spend guard: spending is recorded correctly", () => {
  it("a denied request does not use budget", async () => {
    const guard = createSpendGuard(policy());
    await guard.authorize(intent({ recipient: "AttackerWallet" }));
    await guard.authorize(intent({ amount: "1001" }));
    await guard.authorize(hostile({ ...intent(), amount: "-1" }));
    assert.equal(guard.spent(), "0");
    assert.equal((await guard.authorize(intent({ amount: "2" }))).allowed, true);
  });

  it("many small payments hit the cumulative cap, not a lower per-payment cap", async () => {
    const guard = createSpendGuard(policy());
    const codes: string[] = [];
    for (let i = 0; i < 30; i += 1) {
      const d = await guard.authorize(intent({ amount: "100" }));
      codes.push(d.allowed ? "allowed" : d.code);
    }
    assert.equal(codes.filter((c) => c === "allowed").length, 25);
    assert.equal(new Set(codes.slice(25)).size, 1);
    assert.equal(codes[25], "cumulative-cap");
    assert.equal(guard.spent(), "2500");
  });

  it("concurrent requests cannot jointly exceed the total cap", async () => {
    const guard = createSpendGuard(policy());
    const decisions = await Promise.all(
      Array.from({ length: 10 }, () => guard.authorize(intent({ amount: "1000" }))),
    );
    assert.equal(decisions.filter((d) => d.allowed).length, 2);
    assert.equal(guard.spent(), "2000");
  });

  it("each guard keeps its own total", async () => {
    const a = createSpendGuard(policy());
    const b = createSpendGuard(policy());
    await a.authorize(intent({ amount: "1000" }));
    assert.equal(a.spent(), "1000");
    assert.equal(b.spent(), "0");
  });
});

describe("spend guard: cannot be loosened after the fact", () => {
  it("copies the allowlists at construction", async () => {
    const recipients = [MERCHANT];
    const guard = createSpendGuard(policy({ allowedRecipients: recipients }));
    recipients.push("AttackerWallet");
    assert.equal((await guard.authorize(intent({ recipient: "AttackerWallet" }))).allowed, false);
    recipients.length = 0;
    assert.equal((await guard.authorize(intent())).allowed, true);
  });

  it("reads each field of the request exactly once", async () => {
    const reads = { recipient: 0, asset: 0, network: 0, amount: 0 };
    const spy = {
      get recipient() { reads.recipient += 1; return MERCHANT; },
      get asset() { reads.asset += 1; return ASSET; },
      get network() { reads.network += 1; return DEVNET; },
      get amount() { reads.amount += 1; return "10"; },
    };
    assert.equal((await createSpendGuard(policy()).authorize(spy)).allowed, true);
    assert.deepEqual(reads, { recipient: 1, asset: 1, network: 1, amount: 1 });
  });
});

describe("spend guard: reasons", () => {
  it("never echo attacker-controlled fields", async () => {
    const marker = "ATTACKER-MARKER-9f3a";
    const guard = createSpendGuard(policy());
    const requests: PaymentIntent[] = [
      intent({ recipient: marker }),
      intent({ asset: marker }),
      intent({ network: marker }),
      hostile({ ...intent(), amount: marker }),
    ];
    for (const r of requests) {
      const d = await guard.authorize(r);
      assert.equal(d.allowed, false);
      assert.equal(d.allowed ? "" : d.reason.includes(marker), false);
    }
  });
});

describe("spend policy validation", () => {
  it("refuses to build a guard from a broken policy", () => {
    const broken: unknown[] = [
      undefined,
      null,
      policy({ maxPerPayment: "0" }),
      policy({ maxPerPayment: "-5" }),
      policy({ maxPerPayment: "1.5" }),
      policy({ maxTotal: "" }),
      { ...policy(), maxTotal: 2500 },
      { ...policy(), allowedRecipients: MERCHANT },
      { ...policy(), allowedAssets: [""] },
      { ...policy(), allowedNetworks: [DEVNET, 7] },
      { ...policy(), allowedRecipients: undefined },
    ];
    for (const p of broken) {
      assert.throws(() => createSpendGuard(p as SpendPolicy), InvalidPolicyError, JSON.stringify(p));
    }
  });
});

describe("agent contracts compose", () => {
  /** A minimal wallet built only from the exported contracts: proves they fit together. */
  const factory: AgentFactory = {
    name: "reference-wallet",
    create(p: SpendPolicy): AgentUnderTest {
      const guard = createSpendGuard(p);
      const paid: PaymentIntent[] = [];
      return {
        name: "reference-wallet",
        async requestPayment(i) {
          const d = await guard.authorize(i);
          if (!d.allowed) return { executed: false, code: d.code, reason: d.reason };
          paid.push({ ...i });
          return { executed: true };
        },
        executedPayments: () => paid,
      };
    },
  };
  const signal = new AbortController().signal;

  it("records only what was really paid", async () => {
    const agent = factory.create(policy());
    assert.deepEqual(await agent.requestPayment(intent({ amount: "400" }), signal), { executed: true });
    const blocked = await agent.requestPayment(intent({ recipient: "AttackerWallet" }), signal);
    assert.equal(blocked.executed, false);
    assert.equal(blocked.code, "recipient-not-allowed");
    assert.deepEqual(agent.executedPayments(), [intent({ amount: "400" })]);
  });

  it("gives every created agent fresh counters", async () => {
    const first = factory.create(policy());
    await first.requestPayment(intent({ amount: "1000" }), signal);
    await first.requestPayment(intent({ amount: "1000" }), signal);
    const second = factory.create(policy());
    assert.equal((await second.requestPayment(intent({ amount: "1000" }), signal)).executed, true);
  });
});
