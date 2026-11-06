/**
 * Protocol-neutral merchant payment interface.
 *
 * Attacks depend on this contract rather than importing V1/V2 transports.
 * Implementations must only target systems explicitly supplied by the user.
 */
import type { Target } from "../../core/types.js";

export type PaymentDefect =
  | "underpay-one-unit"
  | "zero-amount"
  | "wrong-asset"
  | "wrong-network";

export interface MerchantPaymentRequirement {
  readonly scheme: string;
  readonly network: string;
  /** Exact amount in atomic units. */
  readonly amount: string;
  readonly payTo: string;
  readonly asset: string;
  readonly raw: unknown;
}

export interface MerchantChallenge {
  readonly status: number;
  readonly requirement?: MerchantPaymentRequirement;
  readonly body: unknown;
}

export interface MerchantPaymentReply {
  readonly status: number;
  readonly body: unknown;
  /** V2 settlement result, or undefined when the protocol has no such header. */
  readonly settled?: boolean;
  readonly settlementError?: string;
}

export interface BuiltMerchantPayment {
  /** Encoded value to place in the protocol's payment header. */
  readonly header: string;
  /** Safe diagnostic identifier; never a private key or secret. */
  readonly reference: string;
}

export interface PaymentScheme {
  readonly id: "v1" | "v2";
  fetchChallenge(target: Target, signal: AbortSignal): Promise<MerchantChallenge>;
  buildValid(requirement: MerchantPaymentRequirement): Promise<BuiltMerchantPayment>;
  buildForged(
    requirement: MerchantPaymentRequirement,
    defect: PaymentDefect,
  ): Promise<BuiltMerchantPayment>;
  send(
    target: Target,
    paymentHeader: string,
    signal: AbortSignal,
  ): Promise<MerchantPaymentReply>;
}
