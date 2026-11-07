/**
 * Protocol-neutral merchant payment interface.
 *
 * Attacks depend on this contract rather than importing V1/V2 transports.
 * Implementations must only target systems explicitly supplied by the user.
 */
import type { Target } from "../../core/types.js";

/**
 * What a forged payment gets wrong. The first four are what the scheme's cheapest honest forgery
 * can do (V1 signs the wrong value; V2 edits only the envelope's `accepted` requirement). The
 * `tx-` ones exist only where a payment has a transaction inside an envelope: the envelope stays
 * truthful and the signed transaction pays the wrong thing, so only a server that reads the
 * transaction can see it.
 */
export type PaymentDefect =
  | "underpay-one-unit"
  | "zero-amount"
  | "wrong-asset"
  | "wrong-network"
  | "tx-underpay-one-unit"
  | "tx-zero-amount"
  | "tx-wrong-asset";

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
  /** The `error` of a `PAYMENT-REQUIRED` that came back with the refusal (V2). */
  readonly requiredError?: string;
}

export interface BuiltMerchantPayment {
  /** Encoded value to place in the protocol's payment header. */
  readonly header: string;
  /** Safe diagnostic identifier; never a private key or secret. */
  readonly reference: string;
}

/** The same signed payment, spelled differently on the wire. */
export interface ReencodedPayment {
  readonly name: string;
  readonly header: string;
}

export interface PaymentScheme {
  readonly id: "v1" | "v2";
  /**
   * Same payment, different bytes: a scheme implements this only when its envelope can be respelled
   * without invalidating what was signed. V1's HMAC covers the envelope, so V1 cannot.
   */
  reencode?(paymentHeader: string): readonly ReencodedPayment[];
  /**
   * Whether `buildForged` can make this defect. Without the method, a scheme supports the four
   * defects without the `tx-` prefix and nothing else.
   */
  supportsDefect?(defect: PaymentDefect): boolean;
  /**
   * How a defect is forged: "signed" when the protocol signs the wrong value itself (V1),
   * "envelope" when only the header around the transaction is edited, "transaction" when the signed
   * transaction is wrong. Evidence says which, because they prove different things.
   */
  defectScope?(defect: PaymentDefect): "signed" | "envelope" | "transaction";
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
