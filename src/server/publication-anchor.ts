import { hash, num } from "starknet";
import { feltPairFromSha256Hex } from "@/domain/cid";
import type {
  PublicationAnchorVerificationInput,
  PublicationAnchorVerifier,
} from "./ports";

const REPORT_PUBLISHED_SELECTOR = num.toHex(hash.starknetKeccak("ReportPublished"));
const ACCEPTED_FINALITY = new Set(["ACCEPTED_ON_L2", "ACCEPTED_ON_L1"]);

export interface PublicationReceiptSource {
  getTransactionReceipt(transactionHash: string): Promise<unknown>;
}

function object(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function normalizedFelt(value: unknown): string | null {
  if (typeof value !== "string" || !/^0x[0-9a-f]+$/i.test(value)) return null;
  try {
    return num.toHex(num.toBigInt(value));
  } catch {
    return null;
  }
}

function status(value: unknown): string | undefined {
  return typeof value === "string" ? value.toUpperCase() : undefined;
}

function pendingReceiptError(error: unknown): boolean {
  const value = object(error);
  const code = value?.code;
  const message = error instanceof Error ? error.message : String(error);
  return (
    code === 24 ||
    code === "24" ||
    code === "TRANSACTION_HASH_NOT_FOUND" ||
    /transaction hash not found|transaction.*not.*found|receipt.*not.*found/i.test(message)
  );
}

function exactFeltArray(value: unknown, length: number): string[] | null {
  if (!Array.isArray(value) || value.length !== length) return null;
  const normalized = value.map(normalizedFelt);
  return normalized.every((entry): entry is string => entry !== null) ? normalized : null;
}

export class StarknetPublicationAnchorVerifier implements PublicationAnchorVerifier {
  constructor(private readonly receiptSource: PublicationReceiptSource) {}

  async verifyReportPublished(input: PublicationAnchorVerificationInput) {
    let receiptValue: unknown;
    try {
      receiptValue = await this.receiptSource.getTransactionReceipt(input.transactionHash);
    } catch (error) {
      if (pendingReceiptError(error)) {
        return { status: "pending" as const, reason: "Publication receipt is not yet available" };
      }
      throw error;
    }

    const wrapper = object(receiptValue);
    const receipt = object(wrapper?.value) ?? wrapper;
    if (!receipt) {
      return { status: "pending" as const, reason: "Publication receipt is not yet available" };
    }

    if (receipt.transaction_hash !== undefined) {
      const receiptHash = normalizedFelt(receipt.transaction_hash);
      const requestedHash = normalizedFelt(input.transactionHash);
      if (!receiptHash || !requestedHash || receiptHash !== requestedHash) {
        return {
          status: "failed" as const,
          reason: "Receipt transaction hash does not match the publication transaction",
        };
      }
    }

    const finality = status(receipt.finality_status ?? receipt.finalityStatus ?? receipt.status);
    const execution = status(receipt.execution_status ?? receipt.executionStatus);
    if (
      finality === "REJECTED" ||
      execution === "REVERTED" ||
      execution === "REJECTED"
    ) {
      return {
        status: "failed" as const,
        reason: execution === "REVERTED"
          ? "Publication transaction reverted"
          : "Publication transaction was rejected",
      };
    }
    if (!finality || !ACCEPTED_FINALITY.has(finality)) {
      return { status: "pending" as const, reason: "Publication transaction is not accepted" };
    }
    if (execution !== "SUCCEEDED") {
      return { status: "failed" as const, reason: "Accepted publication receipt is malformed" };
    }

    const helperAddress = normalizedFelt(input.helperAddress);
    const reportIdHash = normalizedFelt(input.reportIdHash);
    const authorPublicKeyHash = normalizedFelt(input.authorPublicKeyHash);
    const transactionHash = normalizedFelt(input.transactionHash);
    if (!helperAddress || !reportIdHash || !authorPublicKeyHash || !transactionHash) {
      throw new Error("Invalid publication verification input");
    }
    const [digestHigh, digestLow] = feltPairFromSha256Hex(input.artifactSha256)
      .map((felt) => normalizedFelt(felt)) as [string, string];

    const events = Array.isArray(receipt.events) ? receipt.events : [];
    const matching = events.filter((candidate) => {
      const event = object(candidate);
      if (!event || normalizedFelt(event.from_address ?? event.fromAddress) !== helperAddress) {
        return false;
      }
      const keys = exactFeltArray(event.keys, 2);
      const data = exactFeltArray(event.data, 3);
      return Boolean(
        keys &&
        data &&
        keys[0] === REPORT_PUBLISHED_SELECTOR &&
        keys[1] === reportIdHash &&
        data[0] === digestHigh &&
        data[1] === digestLow &&
        data[2] === authorPublicKeyHash,
      );
    });

    if (matching.length !== 1) {
      return {
        status: "failed" as const,
        reason: "Accepted receipt must contain exactly one matching ReportPublished event",
      };
    }
    return { status: "accepted" as const };
  }
}

export class DemoPublicationAnchorVerifier implements PublicationAnchorVerifier {
  async verifyReportPublished() {
    return {
      status: "failed" as const,
      reason: "Demo publications are local and are not chain-verified",
    };
  }
}
