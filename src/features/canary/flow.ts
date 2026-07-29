import type { AsyncStatus, FlowStep } from "./types";
import { sha256CanonicalJson } from "./crypto";
import type {
  ConfirmationKind,
  PublicReportPackage,
  ReleasedReportArtifact,
  StarkSignature,
} from "@/domain/types";

export interface FlowTransition {
  step: FlowStep;
  status: AsyncStatus;
  message: string;
}

export interface PublicationRetry {
  readonly artifact: ReleasedReportArtifact;
  readonly artifactSha256: string;
  readonly acceptedTransactionHash?: string;
  readonly pendingTransactionHash?: string;
  readonly blockedReason?: "terminal_anchor" | "unknown_submission";
}

interface PublicationSources {
  randomUUID: () => string;
  now: () => Date;
  sha256Canonical: (value: unknown) => Promise<string>;
}

const defaultPublicationSources: PublicationSources = {
  randomUUID: () => crypto.randomUUID(),
  now: () => new Date(),
  sha256Canonical: sha256CanonicalJson,
};

const KNOWN_NOT_SUBMITTED_ERROR_CODES = new Set([
  "known_not_submitted",
  "rejected",
  "screening_declined",
  "insufficient_private_balance",
  "proof_failed",
  "submission_failed",
]);

export async function createPublicationRetry(
  input: {
    reportId: string;
    organizationId: string;
    reportHash: string;
    authorPublicKey: string;
    releaseSignature: StarkSignature;
    confirmationKind: ConfirmationKind;
    publicPackage: PublicReportPackage;
  },
  sources: Partial<PublicationSources> = defaultPublicationSources,
): Promise<PublicationRetry> {
  const postId = (sources.randomUUID ?? defaultPublicationSources.randomUUID)();
  const publishedAt = (sources.now ?? defaultPublicationSources.now)().toISOString();
  const artifact: ReleasedReportArtifact = {
    version: "canary-released-report-v1",
    postId,
    reportId: input.reportId,
    organizationId: input.organizationId,
    reportHash: input.reportHash,
    authorPublicKey: input.authorPublicKey,
    releaseSignature: input.releaseSignature,
    publishedAt,
    confirmationKind: input.confirmationKind,
    publicPackage: input.publicPackage,
  };
  return {
    artifact,
    artifactSha256: await (
      sources.sha256Canonical ?? defaultPublicationSources.sha256Canonical
    )(artifact),
  };
}

export function markPublicationAnchorFailed(retry: PublicationRetry): PublicationRetry {
  return {
    artifact: retry.artifact,
    artifactSha256: retry.artifactSha256,
  };
}

export interface PublicationPostPayload {
  artifact: ReleasedReportArtifact;
  artifactSha256: string;
  publicationTransactionHash?: string;
}

export async function executePublicationRetry<T>(
  retry: PublicationRetry,
  dependencies: {
    anchor: (retry: PublicationRetry) => Promise<string>;
    publish: (payload: PublicationPostPayload) => Promise<T>;
  },
): Promise<
  | { ok: true; retry: PublicationRetry; value: T }
  | { ok: false; retry: PublicationRetry; error: unknown }
> {
  if (retry.blockedReason) {
    return {
      ok: false,
      retry,
      error: new Error(
        retry.blockedReason === "terminal_anchor"
          ? "The accepted transaction is not a canonical publication anchor and cannot be replaced."
          : "The wallet submission outcome is unknown and must be reconciled before retrying.",
      ),
    };
  }
  let next = retry;
  if (retry.artifact.confirmationKind === "chain" && !retry.acceptedTransactionHash) {
    if (!retry.pendingTransactionHash) {
      try {
        const acceptedTransactionHash = await dependencies.anchor(retry);
        next = { ...retry, acceptedTransactionHash };
      } catch (error) {
        const anchorFailed = error && typeof error === "object" && "code" in error &&
          error.code === "reverted";
        const errorCode = error && typeof error === "object" && "code" in error &&
          typeof error.code === "string"
            ? error.code
            : undefined;
        const transactionHash =
          error && typeof error === "object" && "transactionHash" in error &&
          typeof error.transactionHash === "string"
            ? error.transactionHash
            : undefined;
        return {
          ok: false,
          retry: anchorFailed
            ? markPublicationAnchorFailed(retry)
            : transactionHash
              ? { ...retry, pendingTransactionHash: transactionHash }
              : errorCode && KNOWN_NOT_SUBMITTED_ERROR_CODES.has(errorCode)
                ? retry
                : { ...retry, blockedReason: "unknown_submission" },
          error,
        };
      }
    }
  }

  try {
    const value = await dependencies.publish({
      artifact: next.artifact,
      artifactSha256: next.artifactSha256,
      publicationTransactionHash:
        next.acceptedTransactionHash ?? next.pendingTransactionHash,
    });
    const publicationStatus = value !== null && typeof value === "object" &&
      "publicationStatus" in value
      ? value.publicationStatus
      : undefined;
    const publicationRetryable = value !== null && typeof value === "object" &&
      "publicationRetryable" in value && value.publicationRetryable === true;
    if (publicationStatus === "failed") {
      next = publicationRetryable
        ? markPublicationAnchorFailed(next)
        : { ...next, blockedReason: "terminal_anchor" };
    } else if (publicationStatus === "anchored" && next.pendingTransactionHash) {
      next = {
        artifact: next.artifact,
        artifactSha256: next.artifactSha256,
        acceptedTransactionHash: next.pendingTransactionHash,
      };
    }
    return { ok: true, retry: next, value };
  } catch (error) {
    return { ok: false, retry: next, error };
  }
}

export function transition(
  current: FlowTransition,
  event:
    | { type: "start"; message: string }
    | { type: "succeed"; step?: FlowStep; message: string }
    | { type: "fail"; message: string }
    | { type: "navigate"; step: FlowStep },
): FlowTransition {
  switch (event.type) {
    case "start":
      return { ...current, status: "pending", message: event.message };
    case "succeed":
      return {
        step: event.step ?? current.step,
        status: "success",
        message: event.message,
      };
    case "fail":
      return { ...current, status: "error", message: event.message };
    case "navigate":
      return { step: event.step, status: "idle", message: "" };
  }
}
