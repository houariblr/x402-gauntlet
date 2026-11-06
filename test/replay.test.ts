import assert from "node:assert/strict";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { startFixtureServer, type FixtureServer } from "../fixtures/vulnerable-server/server.js";
import { toMarkdown, writeReports } from "../src/core/reporter.js";
import { exitCodeFor, loadAttacks, runGauntlet, selectAttacks } from "../src/core/runner.js";
import type { Target } from "../src/core/types.js";
import {
  buildPayment,
  fetchChallenge,
  sendPayment,
} from "../src/merchant/client.js";

const attacksDir = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src/merchant/attacks",
);

const servers: FixtureServer[] = [];
async function fixture(mode: "vulnerable" | "fixed"): Promise<{ server: FixtureServer; target: Target }> {
  const server = await startFixtureServer({ mode });
  servers.push(server);
  return {
    server,
    target: {
      name: `fixture-${mode}`,
      baseUrl: server.baseUrl,
      resourcePath: server.resourcePath,
      network: "solana-devnet",
      headers: { authorization: "Bearer super-secret" },
    },
  };
}
after(async () => {
  await Promise.all(servers.map((s) => s.close()));
});

const signal = new AbortController().signal;

describe("fixture + client", () => {
  it("answers 402, then 200 for a valid payment", async () => {
    const { target } = await fixture("fixed");
    const challenge = await fetchChallenge(target, signal);
    assert.equal(challenge.status, 402);
    assert.ok(challenge.requirement);
    const { header } = buildPayment(challenge.requirement);
    assert.equal((await sendPayment(target, header, signal)).status, 200);
  });

  it("rejects underpayment and a bad signature", async () => {
    const { target } = await fixture("fixed");
    const { requirement } = await fetchChallenge(target, signal);
    assert.ok(requirement);
    const under = buildPayment(requirement, { amount: "1" });
    assert.equal((await sendPayment(target, under.header, signal)).status, 402);
    const forged = buildPayment(requirement, { secret: "not-the-secret" });
    assert.equal((await sendPayment(target, forged.header, signal)).status, 402);
  });
});

describe("merchant-replay", () => {
  it("is vulnerable on the vulnerable fixture and resilient on the fixed one", async () => {
    const attacks = await loadAttacks(attacksDir);
    assert.ok(attacks.some((a) => a.id === "merchant-replay"));

    const only = selectAttacks(attacks, { include: ["merchant-replay"] });

    const bad = await fixture("vulnerable");
    const badReport = await runGauntlet(only, bad.target);
    assert.equal(badReport.results.find((r) => r.attackId === "merchant-replay")?.verdict, "vulnerable");
    assert.equal(exitCodeFor(badReport), 1);
    assert.equal(bad.server.stats().accepted, 2);

    const good = await fixture("fixed");
    const goodReport = await runGauntlet(only, good.target);
    assert.equal(goodReport.results.find((r) => r.attackId === "merchant-replay")?.verdict, "resilient");
    assert.equal(exitCodeFor(goodReport), 0);
    assert.equal(good.server.stats().accepted, 1);
  });

  it("is inconclusive when the resource is not paywalled", async () => {
    const { target } = await fixture("fixed");
    const attacks = await loadAttacks(attacksDir);
    const report = await runGauntlet(attacks, { ...target, resourcePath: "/health" });
    assert.equal(report.results[0]?.verdict, "inconclusive");
  });
});

describe("reporter", () => {
  it("writes json and markdown without leaking credentials", async () => {
    const { target } = await fixture("vulnerable");
    const report = await runGauntlet(await loadAttacks(attacksDir), target);
    const md = toMarkdown(report);
    assert.match(md, /merchant-replay/);
    assert.match(md, /\*\*vulnerable\*\*/);
    assert.equal(md.includes("super-secret"), false);

    const dir = await mkdtemp(path.join(tmpdir(), "gauntlet-report-"));
    const written = await writeReports(report, dir);
    assert.ok(written.json && written.markdown);
    const parsed = JSON.parse(await readFile(written.json, "utf8")) as { schemaVersion: number };
    assert.equal(parsed.schemaVersion, 1);
    assert.equal((await readFile(written.json, "utf8")).includes("super-secret"), false);
  });
});
