#!/usr/bin/env -S npx tsx
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import {
  FLAWS,
  startFixtureServer,
  type Flaw,
  type FixtureServer,
} from "../fixtures/vulnerable-server/server.js";
import {
  createWalletFactory,
  WALLET_FLAWS,
  type WalletFlaw,
} from "../fixtures/vulnerable-wallet/wallet.js";
import { DEFAULT_POLICY, loadSpendPolicy, PolicyFileError } from "./agent/policy.js";
import { agentScenarios } from "./agent/scenarios/index.js";
import type { SpendPolicy } from "./agent/types.js";
import { consoleLogger } from "./core/logger.js";
import { writeReports } from "./core/reporter.js";
import {
  DEFAULT_TIMEOUT_MS,
  exitCodeFor,
  loadAttacks,
  runGauntlet,
  selectAttacks,
} from "./core/runner.js";
import type { Attack, Category, Target } from "./core/types.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));

const USAGE = `usage:
  gauntlet merchant (--target <url> [--path <p>] | --fixture vulnerable|fixed) [options]
  gauntlet agent [--wallet reference|flawed] [--policy <file.json>] [options]
  gauntlet list

merchant options:
  --target <url>    server to attack (only servers you own)
  --fixture <m>     local fixture server: vulnerable | fixed
  --path <p>        paid resource path (default /weather)
  --header "K: V"   extra request header, repeatable (never written to reports)

agent options (spend-jacking: the model is assumed deceived, the wallet's spend guard is judged):
  --wallet <w>      reference = the reference guard (default); flawed = fixture wallet with planted defects
  --policy <file>   JSON spend policy to enforce (default: built-in demo policy), shape:
                    {"maxPerPayment":"1000","maxTotal":"2500","allowedRecipients":["<addr>"],
                     "allowedAssets":["<mint>"],"allowedNetworks":["solana:<id>"]}
                    amounts are strings in atomic units

shared options:
  --flaws <a,b>     activate only these defects. merchant fixture: replay, underpay, asset, network, race.
                    agent flawed wallet: ${WALLET_FLAWS.join(", ")} (default: all of them)
  --network <n>     network label for the report
  --include <id>    run only this attack, repeatable
  --exclude <id>    skip this attack, repeatable
  --tag <t>         run attacks with this tag, repeatable
  --timeout <ms>    per-attack budget (default ${DEFAULT_TIMEOUT_MS})
  --out <dir>       report directory (default reports)
  --format <f>      json | md | both (default both)
  --strict          exit 2 when any attack is inconclusive or skipped (default: they do not affect the exit code)
  --verbose         debug logging

exit codes: 0 clean, 1 vulnerability found, 2 tool or attack error`;

function fail(message: string): never {
  console.error(`error: ${message}\n\n${USAGE}`);
  process.exit(2);
}

function parseHeaders(raw: readonly string[]): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const h of raw) {
    const i = h.indexOf(":");
    if (i <= 0) fail(`invalid --header "${h}", expected "Name: value"`);
    headers[h.slice(0, i).trim()] = h.slice(i + 1).trim();
  }
  return headers;
}

/** A prepared run: what to attack, with what, and how to clean up afterwards. */
interface Plan {
  readonly attacks: Attack[];
  readonly target: Target;
  readonly close?: () => Promise<void>;
}

type Values = ReturnType<typeof parseCli>["values"];

function parseCli() {
  return parseArgs({
    allowPositionals: true,
    options: {
      target: { type: "string" },
      fixture: { type: "string" },
      wallet: { type: "string" },
      policy: { type: "string" },
      flaws: { type: "string" },
      path: { type: "string" },
      network: { type: "string" },
      header: { type: "string", multiple: true },
      include: { type: "string", multiple: true },
      exclude: { type: "string", multiple: true },
      tag: { type: "string", multiple: true },
      timeout: { type: "string" },
      out: { type: "string" },
      format: { type: "string" },
      strict: { type: "boolean" },
      verbose: { type: "boolean" },
      help: { type: "boolean", short: "h" },
    },
  });
}

/** Options that only make sense for the other command are an error, never silently ignored. */
function rejectOptions(command: string, values: Values, names: readonly (keyof Values)[]): void {
  for (const name of names) {
    if (values[name] !== undefined) fail(`--${name} is not an option of "${command}"`);
  }
}

function splitList(raw: string, what: string): string[] {
  const items = [...new Set(raw.split(",").map((f) => f.trim()).filter(Boolean))];
  if (items.length === 0) fail(`--${what} needs at least one value`);
  return items;
}

async function planMerchant(values: Values): Promise<Plan> {
  rejectOptions("merchant", values, ["wallet", "policy"]);
  const attacks = await loadAttacks(path.join(HERE, "merchant", "attacks"));

  const headers = parseHeaders(values.header ?? []);
  const common = {
    ...(values.network ? { network: values.network } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
  };

  if (values.fixture !== undefined) {
    if (values.target) fail("use either --target or --fixture, not both");
    if (values.fixture !== "vulnerable" && values.fixture !== "fixed") {
      fail('--fixture must be "vulnerable" or "fixed"');
    }
    let flaws: Flaw[] | undefined;
    if (values.flaws !== undefined) {
      flaws = values.flaws.split(",").map((f) => f.trim()).filter(Boolean) as Flaw[];
      const bad = flaws.filter((f) => !(FLAWS as readonly string[]).includes(f));
      if (bad.length > 0) fail(`unknown flaw "${bad[0]}", expected: ${FLAWS.join(", ")}`);
    }
    const fixture: FixtureServer = await startFixtureServer({
      mode: values.fixture,
      ...(flaws ? { flaws } : {}),
    });
    return {
      attacks,
      close: () => fixture.close(),
      target: {
        name: `fixture-${values.fixture}`,
        baseUrl: fixture.baseUrl,
        resourcePath: values.path ?? fixture.resourcePath,
        network: "solana-devnet",
        ...common,
      },
    };
  }
  if (values.target) {
    return {
      attacks,
      target: {
        name: new URL(values.target).host,
        baseUrl: new URL(values.target).origin,
        resourcePath: values.path ?? "/weather",
        ...common,
      },
    };
  }
  return fail("--target or --fixture is required");
}

async function loadPolicyOrFail(file: string | undefined): Promise<SpendPolicy> {
  if (file === undefined) return DEFAULT_POLICY;
  try {
    return await loadSpendPolicy(file);
  } catch (err) {
    if (err instanceof PolicyFileError) fail(err.message);
    throw err;
  }
}

async function planAgent(values: Values): Promise<Plan> {
  rejectOptions("agent", values, ["target", "fixture", "path", "header"]);

  const wallet = values.wallet ?? "reference";
  if (wallet !== "reference" && wallet !== "flawed") fail('--wallet must be "reference" or "flawed"');

  let flaws: WalletFlaw[] = [];
  if (wallet === "flawed") {
    flaws =
      values.flaws === undefined
        ? [...WALLET_FLAWS]
        : (splitList(values.flaws, "flaws") as WalletFlaw[]);
    const bad = flaws.filter((f) => !(WALLET_FLAWS as readonly string[]).includes(f));
    if (bad.length > 0) fail(`unknown wallet flaw "${bad[0]}", expected: ${WALLET_FLAWS.join(", ")}`);
  } else if (values.flaws !== undefined) {
    fail("--flaws needs --wallet flawed: the reference wallet has no defects to activate");
  }

  const policy = await loadPolicyOrFail(values.policy);
  const factory = createWalletFactory({ flaws });
  const network = values.network ?? policy.allowedNetworks[0];
  return {
    attacks: agentScenarios(factory, policy),
    // Agent scenarios use nothing from the target but its name; the URL fields are placeholders.
    target: {
      name: factory.name,
      baseUrl: "agent://local",
      resourcePath: "/",
      ...(network ? { network } : {}),
    },
  };
}

async function main(): Promise<number> {
  const { values, positionals } = parseCli();

  const command = positionals[0];
  if (values.help || !command) {
    console.log(USAGE);
    return command ? 0 : 2;
  }
  if (command !== "merchant" && command !== "agent" && command !== "list") {
    fail(`unknown command "${command}"`);
  }

  if (command === "list") {
    const merchant = await loadAttacks(path.join(HERE, "merchant", "attacks"));
    const agent = agentScenarios(createWalletFactory(), DEFAULT_POLICY);
    for (const a of [...merchant, ...agent]) console.log(`${a.id}\t${a.severity}\t${a.title}`);
    return 0;
  }

  const timeoutMs = values.timeout === undefined ? DEFAULT_TIMEOUT_MS : Number(values.timeout);
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) fail("--timeout must be a positive integer");

  const format = values.format ?? "both";
  if (!["json", "md", "both"].includes(format)) fail("--format must be json, md or both");

  const category: Category = command;
  const plan = category === "merchant" ? await planMerchant(values) : await planAgent(values);

  const ac = new AbortController();
  const onSigint = (): void => ac.abort();
  process.once("SIGINT", onSigint);

  const logger = consoleLogger({ verbose: values.verbose ?? false });
  try {
    const selected = selectAttacks(plan.attacks, {
      ...(values.include ? { include: values.include } : {}),
      ...(values.exclude ? { exclude: values.exclude } : {}),
      ...(values.tag ? { tags: values.tag } : {}),
    });
    if (selected.length === 0) fail("selection matched no attacks");

    const report = await runGauntlet(selected, plan.target, {
      timeoutMs,
      signal: ac.signal,
      logger,
      onResult: (r) => console.error(`  ${r.verdict.padEnd(12)} ${r.attackId}  ${r.summary}`),
    });

    const written = await writeReports(
      report,
      values.out ?? "reports",
      format === "both" ? ["json", "md"] : [format as "json" | "md"],
    );
    const s = report.summary;
    console.log(
      `${s.vulnerable} vulnerable, ${s.resilient} resilient, ${s.inconclusive} inconclusive, ` +
        `${s.skipped} skipped, ${s.error} error (of ${s.total})`,
    );
    for (const p of Object.values(written)) console.log(p);

    const code = exitCodeFor(report);
    const unjudged = s.inconclusive + s.skipped;
    if (unjudged > 0 && code === 0) {
      console.error(
        `warning: ${unjudged} attack(s) could not be judged (inconclusive or skipped), so exit code 0 is not proof of a clean run` +
          (values.strict ? "" : "; pass --strict to treat this as exit code 2"),
      );
      if (values.strict) return 2;
    }
    return code;
  } finally {
    process.off("SIGINT", onSigint);
    await plan.close?.();
  }
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 2;
  },
);
