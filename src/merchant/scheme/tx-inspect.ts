/**
 * Reads what a V2 payment transaction actually transfers.
 *
 * A server that only reads the envelope's `accepted` field trusts what the SENDER says was paid.
 * What was paid is in the signed transaction: this reads it (amount, mint, destination account) so
 * the local fixture can judge the transaction, and so the tests can prove a forged payment really
 * differs from the envelope that carries it.
 *
 * Read-only: nothing here signs, builds or sends anything.
 */
import { PublicKey, VersionedTransaction } from "@solana/web3.js";
import { TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@solana/spl-token";

/** SPL Token instruction tag of `TransferChecked`. */
const TRANSFER_CHECKED = 12;

export interface TransferInspection {
  /** Number of instructions in the message; the exact scheme requires exactly three. */
  readonly instructionCount: number;
  readonly programId: string;
  /** Atomic units, as the instruction carries them. */
  readonly amount: bigint;
  readonly decimals: number;
  readonly mint: string;
  readonly destination: string;
}

/** The transfer inside a base64 wire transaction, or `undefined` when it is not a three-instruction `TransferChecked` payment. */
export function inspectTransfer(transactionBase64: string): TransferInspection | undefined {
  try {
    const tx = VersionedTransaction.deserialize(Buffer.from(transactionBase64, "base64"));
    const ixs = tx.message.compiledInstructions;
    const keys = tx.message.staticAccountKeys;
    const transfer = ixs[2];
    if (ixs.length !== 3 || !transfer) return undefined;
    const programId = keys[transfer.programIdIndex];
    if (!programId || !(programId.equals(TOKEN_PROGRAM_ID) || programId.equals(TOKEN_2022_PROGRAM_ID))) {
      return undefined;
    }
    const data = Buffer.from(transfer.data);
    if (data.length < 10 || data[0] !== TRANSFER_CHECKED) return undefined;
    const [, mintIndex, destinationIndex] = transfer.accountKeyIndexes;
    const mint: PublicKey | undefined = mintIndex === undefined ? undefined : keys[mintIndex];
    const destination: PublicKey | undefined = destinationIndex === undefined ? undefined : keys[destinationIndex];
    if (!mint || !destination) return undefined;
    return {
      instructionCount: ixs.length,
      programId: programId.toBase58(),
      amount: data.readBigUInt64LE(1),
      decimals: data[9] ?? 0,
      mint: mint.toBase58(),
      destination: destination.toBase58(),
    };
  } catch {
    return undefined;
  }
}
