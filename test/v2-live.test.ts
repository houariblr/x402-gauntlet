import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { TOKEN_PROGRAM_ID } from "@solana/spl-token";
import { Keypair } from "@solana/web3.js";

import { loadAttacks, runGauntlet } from "../src/core/runner.js";
import type { Verdict } from "../src/core/types.js";
import {
  DEVNET_CAIP2,
  LiveSetupError,
  assertDevnet,
  createLiveV2Scheme,
  loadKeypairFile,
  type LiveChain,
} from "../src/merchant/scheme/v2-live.js";
import { normalizeRequirement } from "../src/merchant/scheme/v2-scheme.js";
import {
  startV2Fixture,
  V2_FIXTURE_REQUIREMENT,
  type V2FixtureFlaw,
} from "../fixtures/vulnerable-server-v2/server.js";

const attacksDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../src/merchant/attacks");

/** A chain with no RPC behind it. `blockhash` fixed makes payments identical unless the scheme varies them. */
function fakeChain(options: { fixedBlockhash?: string; genesis?: string } = {}) {
  const calls = { mint: 0 };
  const chain: LiveChain = {
    getBlockhash: async () => ({
      blockhash: options.fixedBlockhash ?? Keypair.generate().publicKey.toBase58(),
      lastValidBlockHeight: 1,
    }),
    getMint: async () => {
      calls.mint += 1;
      return { decimals: 6, tokenProgramId: TOKEN_PROGRAM_ID };
    },
    getGenesisHash: async () => options.genesis ?? `${DEVNET_CAIP2.slice(7)}wcaWoxPkrZBG`,
  };
  return { chain, calls };
}

async function verdictsFor(flaws: readonly V2FixtureFlaw[]): Promise<Record<string, Verdict>> {
  const fixture = await startV2Fixture({ flaws });
  try {
    const { chain } = fakeChain();
    const report = await runGauntlet(
      await loadAttacks(attacksDir),
      { name: "fixture", baseUrl: fixture.baseUrl, resourcePath: fixture.resourcePath },
      { scheme: createLiveV2Scheme({ payer: Keypair.generate(), chain, minSpacingMs: 0 }) },
    );
    return Object.fromEntries(report.results.map((r) => [r.attackId, r.verdict]));
  } finally {
    await fixture.close();
  }
}

describe("live V2 scheme against the local V2 fixture (fake chain)", () => {
  it("fixed server: replay, race and underpay resilient; settlement skipped (no way to fail it)", async () => {
    assert.deepEqual(await verdictsFor([]), {
      "merchant-race": "resilient",
      "merchant-replay": "resilient",
      "merchant-replay-reencoded": "resilient",
      "merchant-settlement": "skipped",
      "merchant-underpay": "resilient",
    });
  });

  it("replay defect: replay, race and re-encoded replay fire, underpay does not", async () => {
    assert.deepEqual(await verdictsFor(["replay"]), {
      "merchant-race": "vulnerable",
      "merchant-replay": "vulnerable",
      "merchant-replay-reencoded": "vulnerable",
      "merchant-settlement": "skipped",
      "merchant-underpay": "resilient",
    });
  });

  it("underpay defect: only underpay fires", async () => {
    assert.deepEqual(await verdictsFor(["underpay"]), {
      "merchant-race": "resilient",
      "merchant-replay": "resilient",
      "merchant-replay-reencoded": "resilient",
      "merchant-settlement": "skipped",
      "merchant-underpay": "vulnerable",
    });
  });
});

describe("live V2 scheme: payments", () => {
  const requirement = normalizeRequirement(V2_FIXTURE_REQUIREMENT);

  it("two payments from the same blockhash are not byte-identical", async () => {
    const { chain } = fakeChain({ fixedBlockhash: Keypair.generate().publicKey.toBase58() });
    const scheme = createLiveV2Scheme({ payer: Keypair.generate(), chain, minSpacingMs: 0 });
    const a = await scheme.buildValid(requirement);
    const b = await scheme.buildValid(requirement);
    assert.notEqual(a.reference, b.reference);
    assert.notEqual(a.header, b.header);
  });

  it("forged payments are distinct from valid ones too", async () => {
    const { chain } = fakeChain({ fixedBlockhash: Keypair.generate().publicKey.toBase58() });
    const scheme = createLiveV2Scheme({ payer: Keypair.generate(), chain, minSpacingMs: 0 });
    const valid = await scheme.buildValid(requirement);
    const forged = await scheme.buildForged(requirement, "underpay-one-unit");
    assert.notEqual(valid.header, forged.header);
    assert.notEqual(valid.reference, forged.reference);
  });

  it("reads the mint once per asset, not once per payment", async () => {
    const { chain, calls } = fakeChain();
    const scheme = createLiveV2Scheme({ payer: Keypair.generate(), chain, minSpacingMs: 0 });
    await scheme.buildValid(requirement);
    await scheme.buildValid(requirement);
    await scheme.buildForged(requirement, "zero-amount");
    assert.equal(calls.mint, 1);
  });

  it("does not cache a failed mint lookup", async () => {
    let attempts = 0;
    const { chain } = fakeChain();
    const flaky: LiveChain = {
      ...chain,
      getMint: async (asset) => {
        attempts += 1;
        if (attempts === 1) throw new Error("rpc down");
        return chain.getMint(asset);
      },
    };
    const scheme = createLiveV2Scheme({ payer: Keypair.generate(), chain: flaky, minSpacingMs: 0 });
    await assert.rejects(() => scheme.buildValid(requirement), /rpc down/);
    assert.ok((await scheme.buildValid(requirement)).header.length > 0);
  });

  it("spaces payments by the minimum, to stay under RPC rate limits", async () => {
    const { chain } = fakeChain();
    const scheme = createLiveV2Scheme({ payer: Keypair.generate(), chain, minSpacingMs: 120 });
    await scheme.buildValid(requirement);
    const t0 = Date.now();
    await scheme.buildValid(requirement);
    assert.ok(Date.now() - t0 >= 100, `second payment came after ${Date.now() - t0} ms`);
  });
});

describe("live V2 setup refuses what it must", () => {
  it("anything but devnet, even with a devnet RPC", async () => {
    const { chain } = fakeChain();
    await assert.rejects(
      () => assertDevnet("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", chain),
      (err: unknown) => err instanceof LiveSetupError && /limited to devnet/.test(err.message),
    );
  });

  it("a devnet requirement paired with an RPC endpoint on another cluster", async () => {
    const { chain } = fakeChain({ genesis: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d" });
    await assert.rejects(
      () => assertDevnet(DEVNET_CAIP2, chain),
      (err: unknown) => err instanceof LiveSetupError && /not a devnet endpoint/.test(err.message),
    );
  });

  it("accepts devnet on a devnet RPC", async () => {
    const { chain } = fakeChain();
    await assertDevnet(DEVNET_CAIP2, chain);
  });
});

describe("loadKeypairFile", () => {
  let dir: string;
  before(async () => {
    dir = await mkdtemp(path.join(tmpdir(), "gauntlet-key-"));
  });
  after(async () => {
    await rm(dir, { recursive: true, force: true });
  });

  it("reads a solana-keygen style file", async () => {
    const kp = Keypair.generate();
    const file = path.join(dir, "ok.json");
    await writeFile(file, JSON.stringify([...kp.secretKey]));
    assert.equal(loadKeypairFile(file).publicKey.toBase58(), kp.publicKey.toBase58());
  });

  for (const [name, content] of [
    ["not JSON", "nope"],
    ["not an array", "{}"],
    ["wrong length", JSON.stringify([1, 2, 3])],
    ["not bytes", JSON.stringify(Array.from({ length: 64 }, () => 300))],
  ] as const) {
    it(`rejects a file that is ${name}, without echoing its content`, async () => {
      const file = path.join(dir, `${name.replace(/ /g, "-")}.json`);
      await writeFile(file, content);
      assert.throws(
        () => loadKeypairFile(file),
        (err: unknown) => err instanceof LiveSetupError && !err.message.includes(content),
      );
    });
  }

  it("rejects a missing file", () => {
    assert.throws(() => loadKeypairFile(path.join(dir, "missing.json")), LiveSetupError);
  });
});
