import { isReleasedReportArtifactStructure } from "@/domain/released-report-structure";
import { canonicalJson, sha256CanonicalJson } from "./crypto";
import {
  executePublicationRetry,
  type PublicationPostPayload,
  type PublicationRetry,
} from "./flow";

interface PublicationRecoveryStorage {
  setItem(key: string, value: string): void;
  getItem(key: string): string | null;
  removeItem(key: string): void;
}

export interface PublicationRecoveryBinding {
  reportId: string;
  organizationId: string;
  reportHash: string;
  authorPublicKey: string;
  confirmationKind: "chain" | "demo";
}

const RECOVERY_VERSION = "canary-publication-retry-v1" as const;
const RECOVERY_INDEX_VERSION = "canary-publication-retry-index-v1" as const;
const RECOVERY_KEY_PREFIX = "canary:publication-retry:v1:";
const RECOVERY_INDEX_KEY = "canary:publication-retry:index:v1";
const SHA256 = /^0x[0-9a-f]{64}$/;
const TRANSACTION_HASH = /^0x[0-9a-f]+$/i;
const STARK_FIELD_PRIME = (1n << 251n) + 17n * (1n << 192n) + 1n;

export function publicationRetryStorageKey(reportId: string) {
  return `${RECOVERY_KEY_PREFIX}${encodeURIComponent(reportId)}`;
}

export function publicationRetryIndexStorageKey() {
  return RECOVERY_INDEX_KEY;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function exactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
) {
  const allowed = new Set([...required, ...optional]);
  return required.every((key) => Object.hasOwn(value, key)) &&
    Object.keys(value).every((key) => allowed.has(key));
}

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function validTransactionHash(value: unknown): value is string {
  if (typeof value !== "string" || !TRANSACTION_HASH.test(value)) return false;
  try {
    const felt = BigInt(value);
    return felt > 0n && felt < STARK_FIELD_PRIME;
  } catch {
    return false;
  }
}

async function validateRetry(
  value: unknown,
): Promise<PublicationRetry> {
  const retry = record(value);
  if (
    !retry ||
    !exactKeys(
      retry,
      ["artifact", "artifactSha256"],
      ["acceptedTransactionHash", "pendingTransactionHash", "blockedReason"],
    ) ||
    !isReleasedReportArtifactStructure(retry.artifact) ||
    typeof retry.artifactSha256 !== "string" ||
    !SHA256.test(retry.artifactSha256) ||
    (retry.acceptedTransactionHash !== undefined && !validTransactionHash(retry.acceptedTransactionHash)) ||
    (retry.pendingTransactionHash !== undefined && !validTransactionHash(retry.pendingTransactionHash)) ||
    (retry.acceptedTransactionHash !== undefined && retry.pendingTransactionHash !== undefined) ||
    (retry.blockedReason !== undefined &&
      retry.blockedReason !== "terminal_anchor" &&
      retry.blockedReason !== "unknown_submission")
  ) {
    throw new Error("Malformed publication recovery state.");
  }
  if (await sha256CanonicalJson(retry.artifact) !== retry.artifactSha256) {
    throw new Error("Malformed publication recovery state: artifact digest mismatch.");
  }
  return retry as unknown as PublicationRetry;
}

function matchesBinding(retry: PublicationRetry, binding: PublicationRecoveryBinding) {
  return retry.artifact.reportId === binding.reportId &&
    retry.artifact.organizationId === binding.organizationId &&
    retry.artifact.reportHash === binding.reportHash &&
    retry.artifact.authorPublicKey === binding.authorPublicKey &&
    retry.artifact.confirmationKind === binding.confirmationKind;
}

function readRecoveryIndex(storage: PublicationRecoveryStorage): string[] {
  const raw = storage.getItem(RECOVERY_INDEX_KEY);
  if (raw === null) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Malformed publication recovery index.");
  }
  const index = record(parsed);
  if (
    !index ||
    !exactKeys(index, ["version", "reportIds"]) ||
    index.version !== RECOVERY_INDEX_VERSION ||
    !Array.isArray(index.reportIds) ||
    index.reportIds.length > 32 ||
    !index.reportIds.every(nonempty) ||
    new Set(index.reportIds).size !== index.reportIds.length ||
    raw !== canonicalJson(index)
  ) {
    throw new Error("Malformed publication recovery index.");
  }
  return index.reportIds as string[];
}

function writeRecoveryIndex(
  reportIds: string[],
  storage: PublicationRecoveryStorage,
) {
  if (reportIds.length === 0) {
    storage.removeItem(RECOVERY_INDEX_KEY);
    if (storage.getItem(RECOVERY_INDEX_KEY) !== null) {
      throw new Error("Browser storage could not clear the publication recovery index.");
    }
    return;
  }
  const serialized = canonicalJson({
    version: RECOVERY_INDEX_VERSION,
    reportIds: [...reportIds].sort(),
  });
  storage.setItem(RECOVERY_INDEX_KEY, serialized);
  if (storage.getItem(RECOVERY_INDEX_KEY) !== serialized) {
    throw new Error("Browser storage could not persist the publication recovery index exactly.");
  }
}

async function parseRecoveryEnvelope(raw: string) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("Malformed publication recovery state.");
  }
  const envelope = record(parsed);
  if (
    !envelope ||
    !exactKeys(envelope, ["version", "reportId", "retry"]) ||
    envelope.version !== RECOVERY_VERSION ||
    !nonempty(envelope.reportId) ||
    raw !== canonicalJson(envelope)
  ) {
    throw new Error("Malformed publication recovery state.");
  }
  const retry = await validateRetry(envelope.retry);
  if (retry.artifact.reportId !== envelope.reportId) {
    throw new Error("Malformed publication recovery state: report ID mismatch.");
  }
  return { reportId: envelope.reportId, retry };
}

export async function persistPublicationRetry(
  binding: PublicationRecoveryBinding,
  retry: PublicationRetry,
  storage: PublicationRecoveryStorage,
) {
  const validated = await validateRetry(retry);
  if (!matchesBinding(validated, binding)) {
    throw new Error("Publication recovery does not match the current report.");
  }
  const serialized = canonicalJson({
    version: RECOVERY_VERSION,
    reportId: binding.reportId,
    retry: validated,
  });
  const key = publicationRetryStorageKey(binding.reportId);
  storage.setItem(key, serialized);
  if (storage.getItem(key) !== serialized) {
    throw new Error("Browser storage could not persist publication recovery exactly.");
  }
  const reportIds = readRecoveryIndex(storage);
  if (!reportIds.includes(binding.reportId)) {
    writeRecoveryIndex([...reportIds, binding.reportId], storage);
  }
}

export async function retainPublicationRetry(
  binding: PublicationRecoveryBinding,
  retry: PublicationRetry,
  storage: PublicationRecoveryStorage,
  retainInMemory: (retry: PublicationRetry) => void,
) {
  const validated = await validateRetry(retry);
  if (!matchesBinding(validated, binding)) {
    throw new Error("Publication recovery does not match the current report.");
  }
  retainInMemory(validated);
  await persistPublicationRetry(binding, validated, storage);
}

export async function recordPublicationSubmission(
  binding: PublicationRecoveryBinding,
  retry: PublicationRetry,
  transactionHash: string,
  storage: PublicationRecoveryStorage,
) {
  if (
    retry.acceptedTransactionHash ||
    retry.pendingTransactionHash ||
    retry.blockedReason ||
    !validTransactionHash(transactionHash)
  ) {
    throw new Error("Malformed publication recovery transaction state.");
  }
  const submitted: PublicationRetry = {
    artifact: retry.artifact,
    artifactSha256: retry.artifactSha256,
    pendingTransactionHash: transactionHash,
  };
  await persistPublicationRetry(binding, submitted, storage);
  return submitted;
}

export async function restorePublicationRetry(
  binding: PublicationRecoveryBinding,
  storage: PublicationRecoveryStorage,
): Promise<PublicationRetry | null> {
  const raw = storage.getItem(publicationRetryStorageKey(binding.reportId));
  if (raw === null) return null;
  const envelope = await parseRecoveryEnvelope(raw);
  if (envelope.reportId !== binding.reportId) {
    throw new Error("Malformed publication recovery state.");
  }
  const retry = envelope.retry;
  if (!matchesBinding(retry, binding)) {
    throw new Error("Publication recovery does not match the current report.");
  }
  return retry;
}

export async function discoverPublicationRecoveries(
  storage: PublicationRecoveryStorage,
) {
  const reportIds = readRecoveryIndex(storage);
  return Promise.all(reportIds.map(async (reportId) => {
    const raw = storage.getItem(publicationRetryStorageKey(reportId));
    if (raw === null) throw new Error("Malformed publication recovery index: record is missing.");
    const envelope = await parseRecoveryEnvelope(raw);
    if (envelope.reportId !== reportId) {
      throw new Error("Malformed publication recovery index: report ID mismatch.");
    }
    const binding: PublicationRecoveryBinding = {
      reportId,
      organizationId: envelope.retry.artifact.organizationId,
      reportHash: envelope.retry.artifact.reportHash,
      authorPublicKey: envelope.retry.artifact.authorPublicKey,
      confirmationKind: envelope.retry.artifact.confirmationKind,
    };
    if (!matchesBinding(envelope.retry, binding)) {
      throw new Error("Publication recovery does not match the indexed report.");
    }
    return { binding, retry: envelope.retry };
  }));
}

export async function resumeSubmittedPublicationRecoveries<
  T extends {
    publicationStatus: "pending" | "anchored" | "failed" | "demo";
    publicationRetryable?: boolean;
  },
>(
  storage: PublicationRecoveryStorage,
  publishReport: (reportId: string, payload: PublicationPostPayload) => Promise<T>,
): Promise<T[]> {
  const recoveries = await discoverPublicationRecoveries(storage);
  const resumed: T[] = [];
  for (const recovery of recoveries) {
    if (
      recovery.binding.confirmationKind !== "chain" ||
      (!recovery.retry.acceptedTransactionHash && !recovery.retry.pendingTransactionHash)
    ) {
      continue;
    }
    const result = await executePublicationRetry(recovery.retry, {
      anchor: async () => {
        throw new Error("A submitted publication recovery must never request another wallet action.");
      },
      publish: (payload) => publishReport(recovery.binding.reportId, payload),
    });
    if (!result.ok) {
      await persistPublicationRetry(recovery.binding, result.retry, storage);
      throw result.error;
    }
    if (result.value.publicationStatus === "anchored") {
      clearPublicationRetry(recovery.binding.reportId, storage);
    } else {
      await persistPublicationRetry(recovery.binding, result.retry, storage);
    }
    resumed.push(result.value);
  }
  return resumed;
}

export function clearPublicationRetry(
  reportId: string,
  storage: PublicationRecoveryStorage,
) {
  const key = publicationRetryStorageKey(reportId);
  const reportIds = readRecoveryIndex(storage);
  writeRecoveryIndex(reportIds.filter((candidate) => candidate !== reportId), storage);
  storage.removeItem(key);
  if (storage.getItem(key) !== null) {
    throw new Error("Browser storage could not clear completed publication recovery.");
  }
}

export interface PendingReleaseSummary {
  reportId: string;
  postId: string;
  title: string;
  publishedAt: string;
  state: "needs_wallet" | "awaiting_confirmation" | "blocked_unknown" | "blocked_terminal";
  guidance: string;
}

// Summarize a persisted recovery for the author-facing pending-release strip,
// so an interrupted release stays visible instead of silently disappearing
// from the public feed until its anchor is verified.
export function describePendingRelease(retry: PublicationRetry): PendingReleaseSummary {
  const base = {
    reportId: retry.artifact.reportId,
    postId: retry.artifact.postId,
    title: retry.artifact.publicPackage.title,
    publishedAt: retry.artifact.publishedAt,
  };
  if (retry.blockedReason === "terminal_anchor") {
    return {
      ...base,
      state: "blocked_terminal",
      guidance:
        "The accepted transaction is not a canonical publication anchor and cannot be replaced. Reconcile the configured helper and receipt.",
    };
  }
  if (retry.blockedReason === "unknown_submission") {
    return {
      ...base,
      state: "blocked_unknown",
      guidance:
        "The wallet submission outcome is unknown. Reconcile the wallet or chain before retrying; the signed artifact is preserved.",
    };
  }
  if (retry.acceptedTransactionHash || retry.pendingTransactionHash) {
    return {
      ...base,
      state: "awaiting_confirmation",
      guidance:
        "The anchor transaction is submitted and is rechecked automatically when this app loads. No second wallet request will be made.",
    };
  }
  return {
    ...base,
    state: "needs_wallet",
    guidance:
      "The release is signed but its on-chain anchor was never submitted. Continue from your submission session to anchor it; retrying reuses the same signed artifact.",
  };
}
