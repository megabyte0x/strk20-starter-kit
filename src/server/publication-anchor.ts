import { hash, num } from "starknet";
import { feltPairFromSha256Hex } from "@/domain/cid";
import type {
  PublicationAnchorVerificationInput,
  PublicationAnchorVerifier,
} from "./ports";

const REPORT_PUBLISHED_SELECTOR = num.toHex(hash.starknetKeccak("ReportPublished"));
const ACCEPTED_FINALITY = new Set(["ACCEPTED_ON_L2", "ACCEPTED_ON_L1"]);
const STARK_FIELD_PRIME = (1n << 251n) + 17n * (1n << 192n) + 1n;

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

function normalizedTransactionHash(value: unknown): string | null {
  const normalized = normalizedFelt(value);
  if (!normalized) return null;
  const numeric = num.toBigInt(normalized);
  return numeric > 0n && numeric < STARK_FIELD_PRIME ? normalized : null;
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

function safeSequence(value: string): number | null {
  try {
    const numeric = num.toBigInt(value);
    return numeric <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(numeric) : null;
  } catch {
    return null;
  }
}

function failed(
  reason: string,
): { status: "failed"; reason: string } {
  return { status: "failed", reason };
}

export class StarknetPublicationAnchorVerifier implements PublicationAnchorVerifier {
  constructor(private readonly receiptSource: PublicationReceiptSource) {}

  async verifyReportPublished(input: PublicationAnchorVerificationInput) {
    let receiptValue: unknown;
    try {
      receiptValue = await this.receiptSource.getTransactionReceipt(input.transactionHash);
    } catch (error) {
      if (pendingReceiptError(error)) {
        return { status: "pending" as const, reason: "RECEIPT_NOT_AVAILABLE" };
      }
      throw error;
    }

    const wrapper = object(receiptValue);
    const receipt = object(wrapper?.value) ?? wrapper;
    if (!receipt) {
      return { status: "pending" as const, reason: "RECEIPT_NOT_AVAILABLE" };
    }

    const receiptHashValues = [receipt.transaction_hash, receipt.transactionHash]
      .filter((value) => value !== undefined);
    const requestedHash = normalizedTransactionHash(input.transactionHash);
    const receiptHash = receiptHashValues.length === 1
      ? normalizedTransactionHash(receiptHashValues[0])
      : null;
    if (!requestedHash || !receiptHash || receiptHash !== requestedHash) {
      return failed(
        "RECEIPT_TRANSACTION_MISMATCH",
      );
    }

    const finality = status(receipt.finality_status ?? receipt.finalityStatus ?? receipt.status);
    const execution = status(receipt.execution_status ?? receipt.executionStatus);
    if (
      finality === "REJECTED" ||
      execution === "REVERTED" ||
      execution === "REJECTED"
    ) {
      return execution === "REVERTED"
        ? failed("TRANSACTION_REVERTED")
        : failed("TRANSACTION_REJECTED");
    }
    if (!finality || !ACCEPTED_FINALITY.has(finality)) {
      return { status: "pending" as const, reason: "TRANSACTION_NOT_ACCEPTED" };
    }
    if (execution !== "SUCCEEDED") {
      return failed(
        "MALFORMED_ACCEPTED_RECEIPT",
      );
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
    const matchingSequences = events.flatMap((candidate) => {
      const event = object(candidate);
      if (!event || normalizedFelt(event.from_address ?? event.fromAddress) !== helperAddress) {
        return [];
      }
      const keys = exactFeltArray(event.keys, 3);
      const data = exactFeltArray(event.data, 3);
      const reportSequence = keys ? safeSequence(keys[1]) : null;
      return (
        keys &&
        data &&
        reportSequence !== null &&
        keys[0] === REPORT_PUBLISHED_SELECTOR &&
        keys[2] === reportIdHash &&
        data[0] === digestHigh &&
        data[1] === digestLow &&
        data[2] === authorPublicKeyHash
      ) ? [reportSequence] : [];
    });

    if (matchingSequences.length !== 1) {
      return failed(
        "REPORT_PUBLISHED_EVENT_MISMATCH",
      );
    }
    return { status: "accepted" as const, reportSequence: matchingSequences[0] };
  }
}

export class DemoPublicationAnchorVerifier implements PublicationAnchorVerifier {
  async verifyReportPublished() {
    return failed(
      "DEMO_LOCAL_ONLY",
    );
  }
}
