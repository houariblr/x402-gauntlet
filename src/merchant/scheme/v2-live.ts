/**
 * Live V2 scheme: signs real Solana payments with a wallet file and reads the chain over RPC.
 *
 * Everything that touches the key, the network or the RPC is here, so the attacks and the
 * offline `v2-scheme.ts` stay free of it. The caller decides which server may be attacked (the
 * CLI only allows devnet and a server the operator says they own); this file never reads
 * environment variables and never prints or stores key material.
 */
import { readFileSync } from "node:fs";

import { getMint } from "@solana/spl-token";
import { Connection, Keypair, PublicKey } from "@solana/web3.js";

import type { Target } from "../../core/types.js";
import type {
  BuiltMerchantPayment,
  MerchantChallenge,
  MerchantPaymentReply,
  MerchantPaymentRequirement,
  PaymentDefect,
  PaymentScheme,
} from "./payment-scheme.js";
import { DEFAULT_COMPUTE_UNIT_LIMIT, type BlockhashProvider } from "./solana-v2.js";
import { reencodeV2PaymentHeader } from "./forge-v2.js";
import { isTransactionDefect } from "./forge-tx-v2.js";
import { createV2PaymentScheme, normalizeRequirement } from "./v2-scheme.js";
import { fetchChallengeV2, type ResourceDescriptor } from "./v2-transport.js";

/** CAIP-2 id of Solana devnet: "solana:" plus the first 32 characters of the genesis hash. */
export const DEVNET_CAIP2 = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";

export class LiveSetupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LiveSetupError";
  }
}

export interface MintInfo {
  readonly decimals: number;
  readonly tokenProgramId: PublicKey;
}

/** The chain facts a payment needs. Injected, so tests run without an RPC endpoint. */
export interface LiveChain {
  readonly getBlockhash: BlockhashProvider;
  getMint(asset: string): Promise<MintInfo>;
  getGenesisHash(): Promise<string>;
}

export function createRpcChain(rpcUrl: string): LiveChain {
  const connection = new Connection(rpcUrl, "confirmed");
  return {
    getBlockhash: () => connection.getLatestBlockhash("confirmed"),
    async getMint(asset) {
      const key = new PublicKey(asset);
      const account = await connection.getAccountInfo(key, "confirmed");
      if (!account) throw new LiveSetupError(`the asset mint ${asset} does not exist on this cluster`);
      const { decimals } = await getMint(connection, key, "confirmed", account.owner);
      return { decimals, tokenProgramId: account.owner };
    },
    getGenesisHash: () => connection.getGenesisHash(),
  };
}

/** Reads a wallet file (a JSON array of 64 bytes, as solana-keygen writes it). Never logs it. */
export function loadKeypairFile(file: string): Keypair {
  let bytes: unknown;
  try {
    bytes = JSON.parse(readFileSync(file, "utf8"));
  } catch {
    throw new LiveSetupError(`cannot read the wallet file "${file}" as JSON`);
  }
  if (
    !Array.isArray(bytes) ||
    bytes.length !== 64 ||
    !bytes.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
  ) {
    throw new LiveSetupError("the wallet file must hold a JSON array of 64 bytes");
  }
  return Keypair.fromSecretKey(Uint8Array.from(bytes as number[]));
}

/**
 * Refuses anything but devnet, and refuses an RPC endpoint that is on another cluster than the
 * network the server asks to be paid on (so a mainnet RPC can never sign a "devnet" payment).
 */
export async function assertDevnet(network: string, chain: LiveChain): Promise<void> {
  if (network !== DEVNET_CAIP2) {
    throw new LiveSetupError(
      `the server asks for payment on "${network}"; live runs are limited to devnet (${DEVNET_CAIP2})`,
    );
  }
  const genesis = await chain.getGenesisHash();
  if (!genesis.startsWith(DEVNET_CAIP2.slice("solana:".length))) {
    throw new LiveSetupError("the RPC endpoint is not a devnet endpoint; check SOLANA_RPC_URL");
  }
}

export interface LiveV2Options {
  readonly payer: Keypair;
  readonly chain: LiveChain;
  /** Minimum time between two payments being built, to stay under RPC rate limits. Default 1500. */
  readonly minSpacingMs?: number;
}

/** Distinct limits per payment: 20000, 20001, ... (the first is the value proven on devnet). */
const LIMIT_JITTER = 1000;

export function createLiveV2Scheme(options: LiveV2Options): PaymentScheme {
  const spacingMs = options.minSpacingMs ?? 1500;
  const mints = new Map<string, Promise<MintInfo>>();
  let resource: ResourceDescriptor | undefined;
  let built = 0;
  let lastBuildAt = 0;

  // `send` and `id` do not depend on the mint, so one placeholder-free base serves them.
  const base = createV2PaymentScheme({
    payer: options.payer,
    getBlockhash: options.chain.getBlockhash,
    decimals: 0,
  });

  function mintOf(asset: string): Promise<MintInfo> {
    let info = mints.get(asset);
    if (!info) {
      info = options.chain.getMint(asset).catch((err: unknown) => {
        mints.delete(asset); // do not cache a failure
        throw err;
      });
      mints.set(asset, info);
    }
    return info;
  }

  async function pace(): Promise<void> {
    const wait = lastBuildAt + spacingMs - Date.now();
    if (wait > 0) await new Promise<void>((resolve) => setTimeout(resolve, wait));
    lastBuildAt = Date.now();
  }

  async function innerFor(requirement: MerchantPaymentRequirement): Promise<PaymentScheme> {
    const mint = await mintOf(requirement.asset);
    return createV2PaymentScheme({
      payer: options.payer,
      getBlockhash: options.chain.getBlockhash,
      decimals: mint.decimals,
      tokenProgramId: mint.tokenProgramId,
      ...(resource ? { resource } : {}),
      computeUnitLimit: () => DEFAULT_COMPUTE_UNIT_LIMIT + (built++ % LIMIT_JITTER),
    });
  }

  return {
    id: "v2",
    async fetchChallenge(target: Target, signal: AbortSignal): Promise<MerchantChallenge> {
      const challenge = await fetchChallengeV2(target, signal);
      if (challenge.resource) resource = challenge.resource;
      return {
        status: challenge.status,
        body: challenge.raw,
        ...(challenge.requirement ? { requirement: normalizeRequirement(challenge.requirement) } : {}),
      };
    },
    async buildValid(requirement): Promise<BuiltMerchantPayment> {
      const inner = await innerFor(requirement);
      await pace();
      return inner.buildValid(requirement);
    },
    async buildForged(requirement, defect: PaymentDefect): Promise<BuiltMerchantPayment> {
      const inner = await innerFor(requirement);
      await pace();
      return inner.buildForged(requirement, defect);
    },
    reencode: (paymentHeader) => reencodeV2PaymentHeader(paymentHeader),
    supportsDefect: () => true,
    defectScope: (defect) => (isTransactionDefect(defect) ? "transaction" : "envelope"),
    send(target, paymentHeader, signal): Promise<MerchantPaymentReply> {
      return base.send(target, paymentHeader, signal);
    },
  };
}
