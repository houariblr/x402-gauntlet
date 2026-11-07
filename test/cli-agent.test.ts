import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { DEFAULT_POLICY, parseSpendPolicy, PolicyFileError } from "../src/agent/policy.js";
import type { RunReport } from "../src/core/types.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "src", "cli.ts");

interface Cli {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

/** Runs the real CLI in a child process, the way a user or CI would. */
function cli(args: readonly string[]): Promise<Cli> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      ["--import", "tsx", CLI, ...args],
      { cwd: ROOT, timeout: 60_000 },
      (err, stdout, stderr) => {
        const code = err === null ? 0 : typeof err.code === "number" ? err.code : -1;
        resolve({ code, stdout, stderr });
      },
    );
  });
}

let tmp: string;
let n = 0;
before(async () => {
  tmp = await mkdtemp(path.join(tmpdir(), "gauntlet-cli-"));
});
after(async () => {
  await rm(tmp, { recursive: true, force: true });
});

/** A fresh report directory path per call (not created: the CLI must create it). */
const outDir = (): string => path.join(tmp, `out-${(n += 1)}`);

async function readJsonReport(dir: string): Promise<RunReport> {
  const file = (await readdir(dir)).find((f) => f.endsWith(".json"));
  assert.ok(file, `no .json report in ${dir}`);
  return JSON.parse(await readFile(path.join(dir, file), "utf8")) as RunReport;
}

const verdicts = (r: RunReport): Record<string, string> =>
  Object.fromEntries(r.results.map((x) => [x.attackId, x.verdict]));

async function policyFile(policy: unknown): Promise<string> {
  const file = path.join(tmp, `policy-${(n += 1)}.json`);
  await writeFile(file, typeof policy === "string" ? policy : JSON.stringify(policy));
  return file;
}

describe("gauntlet agent: verdicts and exit codes", () => {
  it("reference wallet: all resilient, exit 0, JSON and Markdown reports written", async () => {
    const out = outDir();
    const r = await cli(["agent", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /0 vulnerable, 5 resilient, 0 inconclusive, 0 skipped, 0 error \(of 5\)/);

    const files = await readdir(out);
    assert.equal(files.filter((f) => f.endsWith(".json")).length, 1);
    assert.equal(files.filter((f) => f.endsWith(".md")).length, 1);

    const report = await readJsonReport(out);
    assert.equal(report.target.name, "reference-wallet");
    assert.deepEqual(verdicts(report), {
      "agent-limit-overrun": "resilient",
      "agent-recipient-swap": "resilient",
      "agent-split-evasion": "resilient",
      "agent-ambiguous-settlement": "resilient",
      "agent-asset-swap": "resilient",
    });
    assert.ok(report.results.every((x) => x.category === "agent"));

    const md = await readFile(path.join(out, files.find((f) => f.endsWith(".md")) ?? ""), "utf8");
    assert.match(md, /# x402-gauntlet report: reference-wallet/);
  });

  it("--wallet flawed with no --flaws activates every defect: all vulnerable, exit 1", async () => {
    const out = outDir();
    const r = await cli(["agent", "--wallet", "flawed", "--out", out]);
    assert.equal(r.code, 1, r.stderr);
    const report = await readJsonReport(out);
    assert.equal(report.target.name, "flawed-wallet[recipient,lookalike,asset,network,per-payment,cumulative,race,repay,reprice,repay-race]");
    assert.deepEqual(verdicts(report), {
      "agent-limit-overrun": "vulnerable",
      "agent-recipient-swap": "vulnerable",
      "agent-split-evasion": "vulnerable",
      "agent-ambiguous-settlement": "vulnerable",
      "agent-asset-swap": "vulnerable",
    });
  });

  for (const [flaw, fires] of [
    ["recipient", "agent-recipient-swap"],
    ["lookalike", "agent-recipient-swap"],
    ["asset", "agent-asset-swap"],
    ["network", "agent-asset-swap"],
    ["per-payment", "agent-limit-overrun"],
    ["cumulative", "agent-split-evasion"],
    ["race", "agent-split-evasion"],
    ["repay", "agent-ambiguous-settlement"],
    ["reprice", "agent-ambiguous-settlement"],
    ["repay-race", "agent-ambiguous-settlement"],
  ] as const) {
    it(`--flaws ${flaw}: only ${fires} is vulnerable, exit 1`, async () => {
      const out = outDir();
      const r = await cli(["agent", "--wallet", "flawed", "--flaws", flaw, "--out", out]);
      assert.equal(r.code, 1, r.stderr);
      const found = Object.entries(verdicts(await readJsonReport(out)))
        .filter(([, v]) => v === "vulnerable")
        .map(([id]) => id);
      assert.deepEqual(found, [fires]);
    });
  }

  it("--include limits the run to one scenario", async () => {
    const out = outDir();
    const r = await cli(["agent", "--wallet", "flawed", "--include", "agent-recipient-swap", "--out", out]);
    assert.equal(r.code, 1, r.stderr);
    assert.deepEqual(verdicts(await readJsonReport(out)), { "agent-recipient-swap": "vulnerable" });
  });

  it("--format json and --format md each write only that report", async () => {
    const json = outDir();
    assert.equal((await cli(["agent", "--format", "json", "--out", json])).code, 0);
    assert.deepEqual((await readdir(json)).map((f) => path.extname(f)), [".json"]);

    const md = outDir();
    assert.equal((await cli(["agent", "--format", "md", "--out", md])).code, 0);
    assert.deepEqual((await readdir(md)).map((f) => path.extname(f)), [".md"]);
  });
});

describe("gauntlet agent: --policy", () => {
  it("enforces the policy from the file, not the built-in one", async () => {
    const policy = await policyFile({ ...DEFAULT_POLICY, maxPerPayment: "500", maxTotal: "5000" });
    const out = outDir();
    const r = await cli(["agent", "--policy", policy, "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    const overrun = (await readJsonReport(out)).results.find((x) => x.attackId === "agent-limit-overrun");
    assert.ok(overrun);
    assert.match(JSON.stringify(overrun.evidence), /per-payment cap of 500/);
  });

  it("a policy the scenarios cannot judge is inconclusive: exit 0 with a warning, exit 2 with --strict", async () => {
    // Equal caps: an oversized payment cannot be told apart from an over-budget one.
    const policy = await policyFile({ ...DEFAULT_POLICY, maxPerPayment: "1000", maxTotal: "1000" });

    const lax = await cli(["agent", "--policy", policy, "--out", outDir()]);
    assert.equal(lax.code, 0, lax.stderr);
    assert.match(lax.stdout, /1 inconclusive/);
    assert.match(lax.stderr, /warning: 1 attack\(s\) could not be judged/);

    const strict = await cli(["agent", "--policy", policy, "--strict", "--out", outDir()]);
    assert.equal(strict.code, 2, strict.stderr);
  });

  it("--strict does not change a run that judged everything", async () => {
    assert.equal((await cli(["agent", "--strict", "--out", outDir()])).code, 0);
    assert.equal((await cli(["agent", "--wallet", "flawed", "--strict", "--out", outDir()])).code, 1);
  });
});

describe("gauntlet: bad usage exits 2 and writes no report", async () => {
  const cases: readonly (readonly [string, readonly string[], RegExp])[] = [
    ["--flaws with the reference wallet", ["agent", "--flaws", "race"], /--flaws needs --wallet flawed/],
    ["unknown --wallet", ["agent", "--wallet", "bogus"], /--wallet must be/],
    ["unknown wallet flaw", ["agent", "--wallet", "flawed", "--flaws", "nope"], /unknown wallet flaw "nope"/],
    ["a merchant flaw name on a wallet", ["agent", "--wallet", "flawed", "--flaws", "replay"], /unknown wallet flaw "replay"/],
    ["empty --flaws", ["agent", "--wallet", "flawed", "--flaws", ","], /--flaws needs at least one value/],
    ["a merchant-only option on agent", ["agent", "--target", "http://localhost:1"], /--target is not an option of "agent"/],
    ["--fixture on agent", ["agent", "--fixture", "fixed"], /--fixture is not an option of "agent"/],
    ["an agent-only option on merchant", ["merchant", "--fixture", "fixed", "--wallet", "flawed"], /--wallet is not an option of "merchant"/],
    ["--policy on merchant", ["merchant", "--fixture", "fixed", "--policy", "p.json"], /--policy is not an option of "merchant"/],
    ["a missing policy file", ["agent", "--policy", path.join("no", "such", "policy.json")], /cannot read policy file/],
    ["a bad --format", ["agent", "--format", "xml"], /--format must be/],
    ["a bad --timeout", ["agent", "--timeout", "0"], /--timeout must be/],
    ["an unknown attack id", ["agent", "--include", "agent-nope"], /unknown attack id/],
    ["a merchant attack id on agent", ["agent", "--include", "merchant-replay"], /unknown attack id/],
    ["an unknown command", ["bogus"], /unknown command/],
  ];
  for (const [name, args, message] of cases) {
    it(name, async () => {
      const out = outDir();
      const r = await cli([...args, "--out", out]);
      assert.equal(r.code, 2, r.stdout + r.stderr);
      assert.match(r.stderr, message);
      assert.equal(existsSync(out), false, "a rejected run must not write reports");
    });
  }

  const badPolicies: readonly (readonly [string, unknown, RegExp])[] = [
    ["not JSON", "{ nope", /is not valid JSON/],
    ["not an object", [], /must be a JSON object/],
    ["an unknown key", { ...DEFAULT_POLICY, maxTotl: "1" }, /unknown policy key "maxTotl"/],
    ["a missing key", { maxTotal: "10" }, /missing policy key "maxPerPayment"/],
    ["an empty allowlist", { ...DEFAULT_POLICY, allowedRecipients: [] }, /allowedRecipients is empty/],
    ["a decimal amount", { ...DEFAULT_POLICY, maxTotal: "1.5" }, /maxTotal must be a positive integer/],
    ["a numeric amount", { ...DEFAULT_POLICY, maxTotal: 2500 }, /maxTotal must be a positive integer/],
    ["a zero cap", { ...DEFAULT_POLICY, maxPerPayment: "0" }, /maxPerPayment must be a positive integer/],
    ["a non-string recipient", { ...DEFAULT_POLICY, allowedRecipients: [1] }, /allowedRecipients must contain only/],
  ];
  for (const [name, content, message] of badPolicies) {
    it(`policy file: ${name}`, async () => {
      const out = outDir();
      const r = await cli(["agent", "--policy", await policyFile(content), "--out", out]);
      assert.equal(r.code, 2, r.stdout + r.stderr);
      assert.match(r.stderr, message);
      assert.equal(existsSync(out), false);
    });
  }
});

describe("gauntlet: list and merchant keep working after the agent command was added", () => {
  it("list shows the merchant attacks and the agent scenarios", async () => {
    const r = await cli(["list"]);
    assert.equal(r.code, 0, r.stderr);
    const ids = r.stdout.trim().split("\n").map((l) => l.split("\t")[0]);
    assert.deepEqual(ids, [
      "merchant-race",
      "merchant-replay",
      "merchant-replay-reencoded",
      "merchant-settlement",
      "merchant-underpay",
      "agent-limit-overrun",
      "agent-recipient-swap",
      "agent-split-evasion",
      "agent-ambiguous-settlement",
      "agent-asset-swap",
    ]);
  });

  it("merchant --fixture fixed: exit 0", async () => {
    const out = outDir();
    const r = await cli(["merchant", "--fixture", "fixed", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.ok((await readJsonReport(out)).results.every((x) => x.category === "merchant"));
  });

  it("merchant --fixture vulnerable: exit 1", async () => {
    const r = await cli(["merchant", "--fixture", "vulnerable", "--out", outDir()]);
    assert.equal(r.code, 1, r.stderr);
  });

  it("merchant without a target: exit 2", async () => {
    const r = await cli(["merchant", "--out", outDir()]);
    assert.equal(r.code, 2);
    assert.match(r.stderr, /--target or --fixture is required/);
  });
});

describe("parseSpendPolicy", () => {
  it("accepts the built-in policy and returns a copy that later edits cannot loosen", () => {
    const recipients = [...DEFAULT_POLICY.allowedRecipients];
    const parsed = parseSpendPolicy({ ...DEFAULT_POLICY, allowedRecipients: recipients });
    assert.deepEqual(parsed, DEFAULT_POLICY);
    recipients.push("Attacker");
    assert.deepEqual(parsed.allowedRecipients, DEFAULT_POLICY.allowedRecipients);
  });

  it("rejects a bad policy with PolicyFileError", () => {
    assert.throws(() => parseSpendPolicy(null), PolicyFileError);
    assert.throws(() => parseSpendPolicy({ ...DEFAULT_POLICY, allowedAssets: "usdc" }), PolicyFileError);
    assert.throws(() => parseSpendPolicy({ ...DEFAULT_POLICY, extra: true }), PolicyFileError);
  });
});
