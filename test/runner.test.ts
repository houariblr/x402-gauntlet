import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

import {
  AttackTimeoutError,
  exitCodeFor,
  loadAttacks,
  runGauntlet,
  runOne,
  selectAttacks,
  validateAttack,
} from "../src/core/runner.js";
import { REDACTED, sanitize } from "../src/core/sanitize.js";
import { defineAttack, outcome, type Target } from "../src/core/types.js";

const target: Target = {
  name: "fixture",
  baseUrl: "http://localhost:4021",
  resourcePath: "/weather",
  headers: { authorization: "Bearer super-secret" },
};

const base = {
  title: "t",
  category: "merchant" as const,
  severity: "high" as const,
  description: "d",
};

const ok = (id: string, verdict: "vulnerable" | "resilient" = "resilient") =>
  defineAttack({
    ...base,
    id,
    tags: ["x"],
    async run() {
      return verdict === "vulnerable" ? outcome.vulnerable("bad") : outcome.resilient("fine");
    },
  });

describe("runOne", () => {
  it("returns the outcome with metadata", async () => {
    const r = await runOne(ok("a-one"), target);
    assert.equal(r.verdict, "resilient");
    assert.equal(r.attackId, "a-one");
    assert.ok(r.durationMs >= 0);
  });

  it("turns a thrown error into an error result instead of throwing", async () => {
    const boom = defineAttack({
      ...base,
      id: "boom",
      async run() {
        throw new Error("kaput");
      },
    });
    const r = await runOne(boom, target);
    assert.equal(r.verdict, "error");
    assert.equal(r.error?.message, "kaput");
  });

  it("handles synchronous throws", async () => {
    const sync = {
      ...base,
      id: "sync-throw",
      run: (() => {
        throw new Error("sync");
      }) as never,
    };
    const r = await runOne(sync, target);
    assert.equal(r.verdict, "error");
  });

  it("times out and aborts the attack's signal", async () => {
    let seenAbort = false;
    const slow = defineAttack({
      ...base,
      id: "slow",
      run(ctx) {
        return new Promise((_, reject) => {
          ctx.signal.addEventListener("abort", () => {
            seenAbort = true;
            reject(ctx.signal.reason);
          });
        });
      },
    });
    const r = await runOne(slow, target, { timeoutMs: 20 });
    assert.equal(r.verdict, "error");
    assert.equal(r.error?.name, new AttackTimeoutError("slow", 20).name);
    assert.ok(seenAbort);
  });

  it("times out even if the attack ignores the signal", async () => {
    const stubborn = defineAttack({
      ...base,
      id: "stubborn",
      run: () => new Promise(() => {}),
    });
    const r = await runOne(stubborn, target, { timeoutMs: 20 });
    assert.equal(r.verdict, "error");
  });

  it("rejects malformed outcomes", async () => {
    const bad = {
      ...base,
      id: "bad-outcome",
      run: async () => ({ verdict: "pwned", summary: "x" }),
    };
    const r = await runOne(bad as never, target);
    assert.equal(r.verdict, "error");
    assert.match(r.summary, /invalid verdict/);
  });

  it("sanitizes evidence before it reaches the result", async () => {
    const leaky = defineAttack({
      ...base,
      id: "leaky",
      async run() {
        return outcome.vulnerable("leak", [
          { label: "req", data: { privateKey: "abc", amount: 5n, bytes: new Uint8Array(32) } },
        ]);
      },
    });
    const r = await runOne(leaky, target);
    assert.deepEqual(r.evidence[0]?.data, { privateKey: REDACTED, amount: "5", bytes: "[bytes:32]" });
  });

  it("reports cancellation as skipped", async () => {
    const ac = new AbortController();
    ac.abort();
    const r = await runOne(ok("never"), target, { signal: ac.signal });
    assert.equal(r.verdict, "skipped");
  });
});

describe("runGauntlet", () => {
  it("runs in id order, never leaks headers, and counts verdicts", async () => {
    const seen: string[] = [];
    const report = await runGauntlet(
      [ok("zeta"), ok("alpha", "vulnerable"), ok("mid")],
      target,
      { onResult: (r) => seen.push(r.attackId) },
    );
    assert.deepEqual(seen, ["alpha", "mid", "zeta"]);
    assert.equal(report.summary.vulnerable, 1);
    assert.equal(report.summary.resilient, 2);
    assert.equal(report.summary.total, 3);
    assert.equal("headers" in report.target, false);
    assert.equal(JSON.stringify(report).includes("super-secret"), false);
    assert.equal(exitCodeFor(report), 1);
  });

  it("keeps going after a crash and exits 2", async () => {
    const boom = defineAttack({
      ...base,
      id: "aaa-boom",
      async run() {
        throw new Error("x");
      },
    });
    const report = await runGauntlet([boom, ok("bbb")], target);
    assert.equal(report.results.length, 2);
    assert.equal(exitCodeFor(report), 2);
  });

  it("ignores a throwing onResult hook", async () => {
    const report = await runGauntlet([ok("a")], target, {
      onResult: () => {
        throw new Error("hook");
      },
    });
    assert.equal(report.summary.total, 1);
  });

  it("marks remaining attacks skipped after cancellation", async () => {
    const ac = new AbortController();
    const report = await runGauntlet([ok("a"), ok("b")], target, {
      signal: ac.signal,
      onResult: () => ac.abort(),
    });
    assert.deepEqual(
      report.results.map((r) => r.verdict),
      ["resilient", "skipped"],
    );
  });

  it("rejects duplicate ids", async () => {
    await assert.rejects(runGauntlet([ok("dup"), ok("dup")], target), /duplicate attack id/);
  });
});

describe("selectAttacks", () => {
  const all = [ok("a"), ok("b"), { ...ok("c"), category: "agent" as const }];

  it("filters by include, exclude, category and tag", () => {
    assert.deepEqual(selectAttacks(all, { include: ["a", "b"] }).map((x) => x.id), ["a", "b"]);
    assert.deepEqual(selectAttacks(all, { exclude: ["a"] }).map((x) => x.id), ["b", "c"]);
    assert.deepEqual(selectAttacks(all, { categories: ["agent"] }).map((x) => x.id), ["c"]);
    assert.equal(selectAttacks(all, { tags: ["nope"] }).length, 0);
  });

  it("throws on unknown ids so typos never silently run nothing", () => {
    assert.throws(() => selectAttacks(all, { include: ["zzz"] }), /unknown attack id/);
  });
});

describe("validateAttack / loadAttacks", () => {
  it("flags malformed attacks", () => {
    const problems = validateAttack({ id: "Bad_ID", run: 1 });
    assert.ok(problems.length >= 4);
    assert.deepEqual(validateAttack(ok("fine")), []);
  });

  it("loads default exports from a directory and fails loudly on broken files", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "gauntlet-"));
    const good = `export default { id: "from-disk", title: "t", category: "merchant", severity: "low", description: "d", run: async () => ({ verdict: "resilient", summary: "ok" }) };`;
    await writeFile(path.join(dir, "good.mjs"), good);
    await writeFile(path.join(dir, "ignored.test.mjs"), "throw new Error('must not load');");
    const loaded = await loadAttacks(dir);
    assert.deepEqual(loaded.map((a) => a.id), ["from-disk"]);

    await writeFile(path.join(dir, "broken.mjs"), `export default { id: "NOPE" };`);
    await assert.rejects(loadAttacks(dir), /broken\.mjs: invalid attack/);
  });
});

describe("sanitize", () => {
  it("handles cycles, errors, depth and long strings", () => {
    const cyc: Record<string, unknown> = { name: "x" };
    cyc.self = cyc;
    assert.deepEqual(sanitize(cyc), { name: "x", self: "[circular]" });
    assert.deepEqual(sanitize(new Error("e")), { name: "Error", message: "e" });
    assert.match(String(sanitize("a".repeat(5000))), /\+904 chars/);
    assert.equal(sanitize(Number.NaN), "NaN");
    assert.equal(sanitize(undefined), null);
  });
});
