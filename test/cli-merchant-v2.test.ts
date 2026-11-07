import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import type { RunReport } from "../src/core/types.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "src", "cli.ts");

/** A TCP port nothing is listening on: bind port 0, read it, release it. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address() as { port: number };
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

interface Cli {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

function cli(args: readonly string[], env: Record<string, string> = {}): Promise<Cli> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      ["--import", "tsx", CLI, ...args],
      // No wallet from the developer's shell may leak into a test: live setup must see it unset.
      { cwd: ROOT, timeout: 90_000, env: { ...process.env, SVM_KEYPAIR_FILE: "", ...env } },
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
  tmp = await mkdtemp(path.join(tmpdir(), "gauntlet-v2-cli-"));
});
after(async () => {
  await rm(tmp, { recursive: true, force: true });
});
const outDir = (): string => path.join(tmp, `out-${(n += 1)}`);

async function report(dir: string): Promise<RunReport> {
  const file = (await readdir(dir)).find((f) => f.endsWith(".json"));
  assert.ok(file, `no .json report in ${dir}`);
  return JSON.parse(await readFile(path.join(dir, file), "utf8")) as RunReport;
}
const verdicts = (r: RunReport): Record<string, string> =>
  Object.fromEntries(r.results.map((x) => [x.attackId, x.verdict]));

describe("gauntlet merchant --scheme v2 (local fixture)", () => {
  it("fixed fixture: five attacks, all resilient, exit 0", async () => {
    const out = outDir();
    const r = await cli(["merchant", "--scheme", "v2", "--fixture", "fixed", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /0 vulnerable, 5 resilient, 0 inconclusive, 0 skipped, 0 error \(of 5\)/);
    const rep = await report(out);
    assert.equal(rep.target.name, "fixture-v2-fixed");
    assert.deepEqual(verdicts(rep), {
      "merchant-race": "resilient",
      "merchant-replay": "resilient",
      "merchant-replay-reencoded": "resilient",
      "merchant-settlement": "resilient",
      "merchant-underpay": "resilient",
    });
  });

  it("the report says what a V2 verdict does not prove, in JSON and Markdown", async () => {
    const out = outDir();
    const r = await cli(["merchant", "--scheme", "v2", "--fixture", "fixed", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    const rep = await report(out);
    assert.ok(rep.notes?.some((n) => /Local simulation/.test(n)), JSON.stringify(rep.notes));
    const md = (await readdir(out)).find((f) => f.endsWith(".md"));
    assert.ok(md);
    assert.match(await readFile(path.join(out, md), "utf8"), /## How to read this report/);
  });

  it("a V1 run has no notes", async () => {
    const out = outDir();
    await cli(["merchant", "--fixture", "fixed", "--out", out]);
    assert.equal((await report(out)).notes, undefined);
  });

  it("vulnerable fixture: all five vulnerable, exit 1", async () => {
    const out = outDir();
    const r = await cli(["merchant", "--scheme", "v2", "--fixture", "vulnerable", "--out", out]);
    assert.equal(r.code, 1, r.stderr);
    assert.match(r.stdout, /5 vulnerable/);
  });

  it("--flaws serve-before-settle: only the settlement attack fires", async () => {
    const out = outDir();
    const r = await cli(["merchant", "--scheme", "v2", "--fixture", "fixed", "--flaws", "serve-before-settle", "--out", out]);
    assert.equal(r.code, 1, r.stderr);
    assert.deepEqual(verdicts(await report(out)), {
      "merchant-race": "resilient",
      "merchant-replay": "resilient",
      "merchant-replay-reencoded": "resilient",
      "merchant-settlement": "vulnerable",
      "merchant-underpay": "resilient",
    });
  });

  it("the report holds no transaction and no key material", async () => {
    const out = outDir();
    await cli(["merchant", "--scheme", "v2", "--fixture", "vulnerable", "--out", out]);
    const file = (await readdir(out)).find((f) => f.endsWith(".json"));
    const text = await readFile(path.join(out, file ?? ""), "utf8");
    assert.equal(/secret|privateKey|"transaction"\s*:/i.test(text), false);
  });
});

describe("gauntlet merchant --scheme: what is refused", () => {
  const refused: ReadonlyArray<readonly [string, readonly string[], RegExp]> = [
    ["v2 against a non-local target without the ownership flag", ["merchant", "--scheme", "v2", "--target", "http://example.com"], /--i-own-this-target/],
    ["a local live v2 target with no wallet file set", ["merchant", "--scheme", "v2", "--target", "http://127.0.0.1:9"], /SVM_KEYPAIR_FILE/],
    ["--i-own-this-target on a fixture", ["merchant", "--scheme", "v2", "--fixture", "fixed", "--i-own-this-target"], /only applies to --scheme v2 --target/],
    ["--flaws on a live v2 target", ["merchant", "--scheme", "v2", "--target", "http://127.0.0.1:9", "--flaws", "replay"], /--flaws only applies to --fixture/],
    ["--i-own-this-target on agent", ["agent", "--i-own-this-target"], /is not an option of "agent"/],
    ["an unknown scheme", ["merchant", "--scheme", "v3", "--fixture", "fixed"], /--scheme must be "v1" or "v2"/],
    ["a v2-only flaw on v1", ["merchant", "--scheme", "v1", "--fixture", "fixed", "--flaws", "serve-before-settle"], /unknown flaw "serve-before-settle"/],
    ["a v2-only flaw with the default scheme", ["merchant", "--fixture", "fixed", "--flaws", "serve-before-settle"], /unknown flaw "serve-before-settle"/],
    ["an unknown v2 flaw", ["merchant", "--scheme", "v2", "--fixture", "fixed", "--flaws", "nope"], /unknown flaw "nope"/],
    ["--scheme on agent", ["agent", "--scheme", "v2"], /--scheme is not an option of "agent"/],
    ["the settlement attack on v1", ["merchant", "--fixture", "fixed", "--include", "merchant-settlement"], /unknown attack id/],
  ];
  for (const [name, args, message] of refused) {
    it(`${name}: exit 2`, async () => {
      const r = await cli([...args, "--out", outDir()]);
      assert.equal(r.code, 2, r.stdout);
      assert.match(r.stderr, message);
    });
  }
});

describe("gauntlet merchant --scheme v2 --target: setup problems", () => {
  it("an unreachable server says why and does not print the usage text", async () => {
    const { Keypair } = await import("@solana/web3.js");
    const keyFile = path.join(tmp, "wallet.json");
    await writeFile(keyFile, JSON.stringify([...Keypair.generate().secretKey]));
    // A port that was free a moment ago and has nothing listening: the connection is refused.
    // (Not port 9: fetch treats it as a "bad port" and fails before connecting, on newer Node.)
    const port = await freePort();
    const r = await cli(
      ["merchant", "--scheme", "v2", "--target", `http://127.0.0.1:${port}`, "--out", outDir()],
      { SVM_KEYPAIR_FILE: keyFile },
    );
    assert.equal(r.code, 2, r.stdout);
    assert.match(r.stderr, new RegExp(`cannot reach http://127\\.0\\.0\\.1:${port}/weather: fetch failed \\(ECONNREFUSED\\)`));
    assert.equal(r.stderr.includes("usage:"), false, r.stderr);
  });
});

describe("gauntlet merchant --scheme v2 --target: an unreachable RPC endpoint", () => {
  it("names the RPC host and how to fix it, never the key in its path", async () => {
    const { Keypair } = await import("@solana/web3.js");
    const { startV2Fixture } = await import("../fixtures/vulnerable-server-v2/server.js");
    const fixture = await startV2Fixture(); // asks to be paid on devnet, so setup reaches the RPC check
    try {
      const keyFile = path.join(tmp, "wallet-rpc.json");
      await writeFile(keyFile, JSON.stringify([...Keypair.generate().secretKey]));
      const rpcPort = await freePort();
      const r = await cli(
        ["merchant", "--scheme", "v2", "--target", fixture.baseUrl, "--path", fixture.resourcePath, "--out", outDir()],
        { SVM_KEYPAIR_FILE: keyFile, SOLANA_RPC_URL: `http://127.0.0.1:${rpcPort}/v2/SECRET-API-KEY-123` },
      );
      assert.equal(r.code, 2, r.stdout + r.stderr);
      assert.match(r.stderr, new RegExp(`cannot reach 127\\.0\\.0\\.1:${rpcPort} to check that it is devnet`));
      assert.match(r.stderr, /Check SOLANA_RPC_URL/);
      assert.equal(r.stderr.includes("SECRET-API-KEY-123"), false, "an RPC URL's path may hold the provider's key");
    } finally {
      await fixture.close();
    }
  });
});

describe("gauntlet merchant: V1 is unchanged by the new option", () => {
  it("default scheme runs three attacks, with no settlement attack and no Solana warning", async () => {
    const out = outDir();
    const r = await cli(["merchant", "--fixture", "fixed", "--out", out]);
    assert.equal(r.code, 0, r.stderr);
    assert.match(r.stdout, /0 vulnerable, 3 resilient, 0 inconclusive, 0 skipped, 0 error \(of 3\)/);
    assert.equal(r.stderr.includes("warning"), false, r.stderr);
    assert.equal(r.stderr.includes("bindings"), false, "V1 must not load the Solana library");
  });

  it("--strict still exits 0 on a clean V1 run", async () => {
    const r = await cli(["merchant", "--fixture", "fixed", "--strict", "--out", outDir()]);
    assert.equal(r.code, 0, r.stderr);
  });
});
