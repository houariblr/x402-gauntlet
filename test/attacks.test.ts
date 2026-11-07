import assert from "node:assert/strict";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  startFixtureServer,
  type Flaw,
  type FixtureServer,
} from "../fixtures/vulnerable-server/server.js";
import { forScheme, loadAttacks, runGauntlet } from "../src/core/runner.js";
import type { Verdict } from "../src/core/types.js";

const attacksDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src/merchant/attacks",
);

const servers: FixtureServer[] = [];
after(async () => {
  await Promise.all(servers.map((s) => s.close()));
});

/**
 * Runs every merchant attack against a fixture with exactly `flaws` active. The settlement attack
 * is left out: V1 has no settlement result, so it is skipped here (checked separately below).
 */
async function verdictsFor(flaws: readonly Flaw[]): Promise<Record<string, Verdict>> {
  const server = await startFixtureServer({ mode: "fixed", flaws });
  servers.push(server);
  const report = await runGauntlet(forScheme(await loadAttacks(attacksDir), "v1"), {
    name: "fixture",
    baseUrl: server.baseUrl,
    resourcePath: server.resourcePath,
  });
  return Object.fromEntries(
    report.results.filter((r) => r.attackId !== "merchant-settlement").map((r) => [r.attackId, r.verdict]),
  );
}

describe("attack matrix: each attack fires only on its own defect", () => {
  it("fixed server: everything resilient", async () => {
    assert.deepEqual(await verdictsFor([]), {
      "merchant-race": "resilient",
      "merchant-replay": "resilient",
      "merchant-underpay": "resilient",
    });
  });

  it("replay defect: replay and race (nothing is recorded), not underpay", async () => {
    assert.deepEqual(await verdictsFor(["replay"]), {
      "merchant-race": "vulnerable",
      "merchant-replay": "vulnerable",
      "merchant-underpay": "resilient",
    });
  });

  it("race defect alone: sequential replay is rejected, concurrent replay is not", async () => {
    assert.deepEqual(await verdictsFor(["race"]), {
      "merchant-race": "vulnerable",
      "merchant-replay": "resilient",
      "merchant-underpay": "resilient",
    });
  });

  for (const flaw of ["underpay", "asset", "network"] as const) {
    it(`${flaw} defect: only underpay fires`, async () => {
      assert.deepEqual(await verdictsFor([flaw]), {
        "merchant-race": "resilient",
        "merchant-replay": "resilient",
        "merchant-underpay": "vulnerable",
      });
    });
  }

  it("all defects: everything vulnerable", async () => {
    assert.deepEqual(await verdictsFor(["replay", "underpay", "asset", "network", "race"]), {
      "merchant-race": "vulnerable",
      "merchant-replay": "vulnerable",
      "merchant-underpay": "vulnerable",
    });
  });
});

describe("merchant-underpay evidence", () => {
  it("names exactly the variants the server accepted", async () => {
    const server = await startFixtureServer({ mode: "fixed", flaws: ["asset"] });
    servers.push(server);
    const attacks = await loadAttacks(attacksDir);
    const underpay = attacks.filter((a) => a.id === "merchant-underpay");
    const report = await runGauntlet(underpay, {
      name: "fixture",
      baseUrl: server.baseUrl,
      resourcePath: server.resourcePath,
    });
    const r = report.results[0];
    assert.match(r?.summary ?? "", /1 of 4 .*wrong-asset/);
  });
});

describe("merchant-settlement on V1", () => {
  it("is skipped: the target has no way to fail settlement and V1 reports none", async () => {
    const server = await startFixtureServer({ mode: "vulnerable" });
    servers.push(server);
    const report = await runGauntlet(await loadAttacks(attacksDir), {
      name: "fixture",
      baseUrl: server.baseUrl,
      resourcePath: server.resourcePath,
    });
    const r = report.results.find((x) => x.attackId === "merchant-settlement");
    assert.equal(r?.verdict, "skipped");
    assert.match(r?.summary ?? "", /no known way to make settlement fail/);
  });
});
