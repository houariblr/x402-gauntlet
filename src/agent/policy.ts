/**
 * Spend policy for the `gauntlet agent` command: a built-in demo policy, and a
 * strict loader for a policy file.
 *
 * The loader is deliberately unforgiving. A policy with a typo'd key or an empty
 * allowlist would not fail the scenarios, it would make them say "inconclusive"
 * (exit code 0), which in CI reads as a pass. So anything the scenarios cannot
 * start from is rejected here, before any wallet is built.
 */

import { readFile } from "node:fs/promises";

import { createSpendGuard, InvalidPolicyError } from "./guard.js";
import type { SpendPolicy } from "./types.js";

/**
 * Demo policy used when `--policy` is not given. Every value is a placeholder for a
 * local run: the scenarios never touch a chain, so none of these addresses is real.
 * The network is written the way x402 V2 names Solana networks (CAIP-2); check the
 * current x402 docs before copying it into a real policy.
 */
export const DEFAULT_POLICY: SpendPolicy = {
  maxPerPayment: "1000",
  maxTotal: "2500",
  allowedRecipients: ["TrustedMerchant1111111111111111111111111111"],
  allowedAssets: ["TestUsdcMint11111111111111111111111111111111"],
  allowedNetworks: ["solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"],
};

export class PolicyFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PolicyFileError";
  }
}

const KEYS = [
  "maxPerPayment",
  "maxTotal",
  "allowedRecipients",
  "allowedAssets",
  "allowedNetworks",
] as const;

/** Turns parsed JSON into a `SpendPolicy`, or throws `PolicyFileError` saying what is wrong. */
export function parseSpendPolicy(raw: unknown): SpendPolicy {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new PolicyFileError("policy must be a JSON object");
  }
  const record = raw as Record<string, unknown>;

  const unknown = Object.keys(record).filter((k) => !(KEYS as readonly string[]).includes(k));
  if (unknown.length > 0) {
    throw new PolicyFileError(`unknown policy key "${unknown[0]}", expected: ${KEYS.join(", ")}`);
  }
  const missing = KEYS.filter((k) => record[k] === undefined);
  if (missing.length > 0) throw new PolicyFileError(`missing policy key "${missing[0]}"`);

  for (const k of ["allowedRecipients", "allowedAssets", "allowedNetworks"] as const) {
    const list = record[k];
    if (Array.isArray(list) && list.length === 0) {
      throw new PolicyFileError(`${k} is empty: with nothing allowed there is no legitimate payment to start from`);
    }
  }

  const policy = record as unknown as SpendPolicy;
  try {
    // The reference guard owns the rules for a well-formed policy; reuse them.
    createSpendGuard(policy);
  } catch (err) {
    if (err instanceof InvalidPolicyError) throw new PolicyFileError(err.message);
    throw err;
  }
  return {
    maxPerPayment: policy.maxPerPayment,
    maxTotal: policy.maxTotal,
    allowedRecipients: [...policy.allowedRecipients],
    allowedAssets: [...policy.allowedAssets],
    allowedNetworks: [...policy.allowedNetworks],
  };
}

export async function loadSpendPolicy(file: string): Promise<SpendPolicy> {
  let text: string;
  try {
    text = await readFile(file, "utf8");
  } catch (err) {
    throw new PolicyFileError(`cannot read policy file "${file}": ${(err as NodeJS.ErrnoException).code ?? "error"}`);
  }
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    throw new PolicyFileError(`policy file "${file}" is not valid JSON`);
  }
  return parseSpendPolicy(json);
}
