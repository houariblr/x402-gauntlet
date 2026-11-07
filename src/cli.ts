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
import { V2_FIXTURE_FLAWS, startV2Fixture, V2_FIXTURE_REQUIREMENT, type V2FixtureFlaw } from "../fixtures/vulnerable-server-v2/server.js";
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
  forScheme,
  loadAttacks,
  runGauntlet,
  selectAttacks,
} from "./core/runner.js";
import type { Attack, Category, Target } from "./core/types.js";
import type { PaymentScheme } from "./merchant/scheme/payment-scheme.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));

const USAGE = `usage:
  gauntlet merchant (--target <url> [--path <p>] | --fixture vulnerable|fixed) [--scheme v1|v2] [options]
  gauntlet agent [--wallet reference|flawed] [--policy <file.json>] [options]
  gauntlet list

merchant options:
  --target <url>    server to attack (only servers you own)
  --fixture <m>     local fixture server: vulnerable | fixed
  --scheme <s>      payment protocol: v1 = mock HMAC with X-PAYMENT (default); v2 = x402 V2 with
                    PAYMENT-SIGNATURE and a real Solana transaction.
                    v2 with --fixture: local simulation, throwaway key, no network.
                    v2 with --target: LIVE, devnet only. Signs real payments (at most 15) with the wallet
                    file in SVM_KEYPAIR_FILE; SOLANA_RPC_URL defaults to devnet. A server that is not on
                    this machine also needs --i-own-this-target
  --i-own-this-target  confirm that a non-local --target is yours (live v2 only)
  --path <p>        paid resource path (default /weather)
  --header "K: V"   extra request header, repeatable (never written to reports)

agent options (spend-jacking: the model is assumed deceived, the wallet's spend guard is judged):
  --wallet <w>      reference = the reference guard (default); flawed = fixture wallet with planted defects
  --policy <file>   JSON spend policy to enforce (default: built-in demo policy), shape:
                    {"maxPerPayment":"1000","maxTotal":"2500","allowedRecipients":["<addr>"],
                     "allowedAssets":["<mint>"],"allowedNetworks":["solana:<id>"]}
                    amounts are strings in atomic units

shared options:
  --flaws <a,b>     activate only these defects. merchant fixture v1: ${FLAWS.join(", ")}; v2: ${V2_FIXTURE_FLAWS.join(", ")}.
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

/** A problem with the environment, not with how the command was typed: no usage text. */
function failSetup(message: string): never {
  console.error(`error: ${message}`);
  process.exit(2);
}

/** `fetch failed` alone hides the reason; Node puts it (ECONNREFUSED, ENOTFOUND...) in `cause`. */
function describeError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const cause = (err as { cause?: { code?: unknown; message?: unknown } }).cause;
  const detail = cause?.code ?? cause?.message;
  return typeof detail === "string" ? `${err.message} (${detail})` : err.message;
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
  /** Payment protocol for merchant attacks; absent means V1. */
  readonly scheme?: PaymentScheme;
  /** Caveats copied into the report. */
  readonly notes?: readonly string[];
  readonly close?: () => Promise<void>;
}

type Values = ReturnType<typeof parseCli>["values"];

function parseCli() {
  return parseArgs({
    allowPositionals: true,
    options: {
      target: { type: "string" },
      fixture: { type: "string" },
      scheme: { type: "string" },
      "i-own-this-target": { type: "boolean" },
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
  const scheme = values.scheme ?? "v1";
  if (scheme !== "v1" && scheme !== "v2") fail('--scheme must be "v1" or "v2"');
  const loaded = await loadAttacks(path.join(HERE, "merchant", "attacks"));
  // Some attacks need what only one protocol has (V2 reports settlement and has a respellable envelope).
  const attacks = forScheme(loaded, scheme);

  const headers = parseHeaders(values.header ?? []);
  const common = {
    ...(values.network ? { network: values.network } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
  };

  if (values["i-own-this-target"] && !(scheme === "v2" && values.target)) {
    fail("--i-own-this-target only applies to --scheme v2 --target");
  }
  if (scheme === "v2" && values.target) return planMerchantLiveV2(values, values.target, attacks, common);

  if (values.fixture !== undefined) {
    if (values.target) fail("use either --target or --fixture, not both");
    if (values.fixture !== "vulnerable" && values.fixture !== "fixed") {
      fail('--fixture must be "vulnerable" or "fixed"');
    }
    if (scheme === "v2") return planMerchantV2(values, values.fixture, attacks, common);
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

/** The V2 fixture speaks x402 V2 and settles in memory; the payments are signed with a throwaway key. */
async function planMerchantV2(
  values: Values,
  mode: "vulnerable" | "fixed",
  attacks: Attack[],
  common: Partial<Pick<Target, "network" | "headers">>,
): Promise<Plan> {
  let flaws: V2FixtureFlaw[] = mode === "vulnerable" ? [...V2_FIXTURE_FLAWS] : [];
  if (values.flaws !== undefined) {
    flaws = splitList(values.flaws, "flaws") as V2FixtureFlaw[];
    const bad = flaws.filter((f) => !(V2_FIXTURE_FLAWS as readonly string[]).includes(f));
    if (bad.length > 0) fail(`unknown flaw "${bad[0]}", expected: ${V2_FIXTURE_FLAWS.join(", ")}`);
  }
  // Loaded only now: the Solana library prints a warning when imported, which V1 runs should not show.
  const [{ Keypair }, { createV2PaymentScheme }] = await Promise.all([
    import("@solana/web3.js"),
    import("./merchant/scheme/v2-scheme.js"),
  ]);
  const fixture = await startV2Fixture({ flaws });
  return {
    attacks,
    close: () => fixture.close(),
    notes: FIXTURE_V2_NOTES,
    scheme: createV2PaymentScheme({
      payer: Keypair.generate(),
      decimals: 6,
      // No RPC: a fresh random value per payment, so no two payments are byte-identical.
      getBlockhash: async () => ({ blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 1 }),
    }),
    target: {
      name: `fixture-v2-${mode}`,
      baseUrl: fixture.baseUrl,
      resourcePath: values.path ?? fixture.resourcePath,
      network: V2_FIXTURE_REQUIREMENT.network,
      failSettlementPath: `${fixture.resourcePath}?settlement=fail`,
      ...common,
    },
  };
}

const FIXTURE_V2_NOTES: readonly string[] = [
  "Local simulation: the V2 fixture checks the envelope only. It never parses the transaction, runs no facilitator and touches no chain.",
  "Forged payments change only the envelope's `accepted` requirement; the transaction inside is the valid one. The result says whether a merchant binds the envelope to what it asked for, not whether anything is exploitable on-chain.",
];

const LIVE_V2_NOTES: readonly string[] = [
  "Live run against a server the operator owns, on Solana devnet. Every payment sent, valid or forged, carries a real signed transfer and may settle on devnet.",
  "Forged payments change only the envelope's `accepted` requirement; the signed transaction inside is the valid one. A merchant or facilitator that checks the transaction instead of the envelope will correctly refuse them.",
  "`resilient` means the server refused these probes, not that it is secure. A facilitator that verifies on-chain refuses most malformed payments by itself, so a live run mainly exposes a merchant that skips its own checks or serves before settlement.",
  "`merchant-settlement` was not run: a failed settlement cannot be provoked on a live server.",
  "Payments are made distinct by varying the compute unit limit (20000, 20001, ...). Whether a facilitator accepts that is only known from the run: a control payment that is refused makes the attack inconclusive, never resilient.",
];

/** Hosts that are this machine; any other host needs --i-own-this-target. */
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/**
 * Live V2: signs real devnet payments with the wallet in SVM_KEYPAIR_FILE. Gated on purpose:
 * devnet only (checked against both the server's requirement and the RPC endpoint), and a
 * server that is not on this machine needs the operator to say they own it.
 */
async function planMerchantLiveV2(
  values: Values,
  targetUrl: string,
  attacks: Attack[],
  common: Partial<Pick<Target, "network" | "headers">>,
): Promise<Plan> {
  if (values.flaws !== undefined) fail("--flaws only applies to --fixture");
  let url: URL;
  try {
    url = new URL(targetUrl);
  } catch {
    return fail(`--target "${targetUrl}" is not a URL`);
  }
  if (!LOOPBACK_HOSTS.has(url.hostname) && !values["i-own-this-target"]) {
    fail(
      `${url.hostname} is not this machine. Live V2 attacks sign real payments and race a server: ` +
        "pass --i-own-this-target to confirm it is yours",
    );
  }
  const keyFile = process.env.SVM_KEYPAIR_FILE;
  if (!keyFile) {
    fail("set SVM_KEYPAIR_FILE to the path of a devnet-only wallet file; the key is read on this machine and never written anywhere");
  }
  const rpcUrl = process.env.SOLANA_RPC_URL || "https://api.devnet.solana.com";

  const { LiveSetupError, assertDevnet, createLiveV2Scheme, createRpcChain, loadKeypairFile } =
    await import("./merchant/scheme/v2-live.js");
  const { fetchChallengeV2 } = await import("./merchant/scheme/v2-transport.js");

  const target: Target = {
    name: url.host,
    baseUrl: url.origin,
    resourcePath: values.path ?? (url.pathname !== "/" ? url.pathname : "/weather"),
    ...common,
  };
  try {
    const payer = loadKeypairFile(keyFile);
    let challenge: Awaited<ReturnType<typeof fetchChallengeV2>>;
    try {
      challenge = await fetchChallengeV2(target, AbortSignal.timeout(15_000));
    } catch (err) {
      return failSetup(`cannot reach ${url.origin}${target.resourcePath}: ${describeError(err)}. Is the server running?`);
    }
    if (!challenge.requirement) {
      return failSetup(
        `${url.origin}${target.resourcePath} did not answer 402 with a V2 payment requirement (status ${challenge.status})`,
      );
    }
    const chain = createRpcChain(rpcUrl);
    try {
      await assertDevnet(challenge.requirement.network, chain);
    } catch (err) {
      if (err instanceof LiveSetupError) throw err;
      // Only the host is named: an RPC URL often carries the provider's API key in its path.
      let rpcHost = "the Solana RPC endpoint";
      try {
        rpcHost = new URL(rpcUrl).host;
      } catch {
        // not a URL: say nothing about it rather than echo it
      }
      return failSetup(
        `cannot reach ${rpcHost} to check that it is devnet: ${describeError(err)}. ` +
          (process.env.SOLANA_RPC_URL
            ? "Check SOLANA_RPC_URL, or try another devnet endpoint."
            : "Set SOLANA_RPC_URL to a devnet endpoint you can reach (the public one is often slow or rate limited)."),
      );
    }

    // Settlement cannot be provoked on a live server, so that attack would only ever be skipped.
    const runnable = attacks.filter((a) => !a.tags?.includes("settlement"));
    console.error(
      `live V2 run on devnet: payer ${payer.publicKey.toBase58()}, ${challenge.requirement.amount} atomic units per payment, ` +
        `at most 15 real payments (replay 1, re-encoded replay 1, underpay 1 + 7 forged, race up to 5: 3 rounds, repeated at most twice)`,
    );
    return {
      attacks: runnable,
      notes: LIVE_V2_NOTES,
      scheme: createLiveV2Scheme({ payer, chain }),
      target: { ...target, network: challenge.requirement.network },
    };
  } catch (err) {
    if (err instanceof LiveSetupError) return failSetup(err.message);
    return failSetup(`live V2 setup failed: ${describeError(err)}`);
  }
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
  rejectOptions("agent", values, ["target", "fixture", "path", "header", "scheme", "i-own-this-target"]);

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
      ...(plan.scheme ? { scheme: plan.scheme } : {}),
      ...(plan.notes ? { notes: plan.notes } : {}),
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
