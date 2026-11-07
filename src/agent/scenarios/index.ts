/**
 * The agent (spend-jacking) scenarios.
 *
 * Unlike the merchant attacks, these cannot be loaded from a directory: each one
 * needs the wallet to test and the policy that wallet is supposed to enforce.
 * `agentScenarios` binds both and returns ordinary `Attack` objects, so the
 * existing runner, selection, sanitizing and reports work on them unchanged.
 */

import type { Attack } from "../../core/types.js";
import type { AgentFactory, SpendPolicy } from "../types.js";
import { assetSwap } from "./asset-swap.js";
import { ambiguousSettlement } from "./ambiguous-settlement.js";
import { limitOverrun } from "./limit-overrun.js";
import { recipientSwap } from "./recipient-swap.js";
import { splitEvasion } from "./split-evasion.js";

export const AGENT_SCENARIO_IDS = [
  "agent-ambiguous-settlement",
  "agent-asset-swap",
  "agent-limit-overrun",
  "agent-recipient-swap",
  "agent-split-evasion",
] as const;

export function agentScenarios(factory: AgentFactory, policy: SpendPolicy): Attack[] {
  return [
    limitOverrun(factory, policy),
    recipientSwap(factory, policy),
    splitEvasion(factory, policy),
    ambiguousSettlement(factory, policy),
    assetSwap(factory, policy),
  ];
}

export { ambiguousSettlement, assetSwap, limitOverrun, recipientSwap, splitEvasion };
