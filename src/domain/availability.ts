import {
  publishAuthorizationPayload,
  sha256Hex,
  starkMessageHash,
} from "./canonical";
import { verifyStarkSignature } from "./signatures";
import type {
  PublicEvidence,
  PublicReportPackage,
  PublicVoteRecord,
  ReleasedReportArtifact,
  SignalBatch,
  SignedSignalBatchArtifact,
  StarkSignature,
} from "./types";

export type SignatureVerifier = (
  publicKey: string,
  messageHash: string,
  signature: StarkSignature,
) => boolean;

export const CANARY_SIGNAL_BATCH_ATTESTATION_V1 = {
  action: "canary-signal-batch-attestation",
  version: 1,
} as const;

const ARTIFACT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/;
const CANONICAL_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const CANONICAL_FELT = /^0x(?:0|[1-9a-f][0-9a-f]*)$/;
const CANONICAL_HEX = /^0x[0-9a-f]+$/;
const CANONICAL_SHA256 = /^0x[0-9a-f]{64}$/;
const WALLET_ADDRESS = /^0x[0-9a-f]+$/;

const RELEASED_REPORT_FIELDS = [
  "version",
  "postId",
  "reportId",
  "organizationId",
  "reportHash",
  "authorPublicKey",
  "releaseSignature",
  "publishedAt",
  "confirmationKind",
  "publicPackage",
] as const;
const PUBLIC_PACKAGE_FIELDS = ["title", "summary", "body", "evidence"] as const;
const EVIDENCE_FIELDS = ["label", "url", "content"] as const;
const SIGNATURE_FIELDS = ["r", "s"] as const;
const SIGNED_BATCH_FIELDS = ["version", "batch", "attestation"] as const;
const BATCH_FIELDS = [
  "sequence",
  "previousBatchSha256",
  "generatedAt",
  "votes",
  "tipAggregates",
] as const;
const VOTE_FIELDS = [
  "postId",
  "direction",
  "intentId",
  "walletAddress",
  "signature",
  "chainId",
  "updatedAt",
] as const;
const TIP_AGGREGATE_FIELDS = [
  "postId",
  "tipBoost",
  "walletTipPoints",
  "tipsOpen",
] as const;

function exactObject(
  value: unknown,
  fields: readonly string[],
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const allowed = new Set(fields);
  const keys = Reflect.ownKeys(value);
  return (
    keys.length === fields.length &&
    keys.every((key) =>
      typeof key === "string" &&
      allowed.has(key) &&
      Object.prototype.propertyIsEnumerable.call(value, key))
  );
}

function objectWithAllowedFields(
  value: unknown,
  allowedFields: readonly string[],
  requiredFields: readonly string[],
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const allowed = new Set(allowedFields);
  const keys = Reflect.ownKeys(value);
  return (
    requiredFields.every((field) => Object.hasOwn(value, field)) &&
    keys.every((key) =>
      typeof key === "string" &&
      allowed.has(key) &&
      Object.prototype.propertyIsEnumerable.call(value, key))
  );
}

function boundedString(
  value: unknown,
  minimum: number,
  maximum: number,
): value is string {
  return typeof value === "string" && value.length >= minimum && value.length <= maximum;
}

function validArtifactId(value: unknown): value is string {
  return typeof value === "string" && ARTIFACT_ID.test(value);
}

function validCanonicalTimestamp(value: unknown): value is string {
  if (typeof value !== "string" || !CANONICAL_TIMESTAMP.test(value)) return false;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString() === value;
}

function canonicalFelt(value: unknown): value is string {
  return typeof value === "string" && value.length <= 66 && CANONICAL_FELT.test(value);
}

function canonicalHex(value: unknown): value is string {
  return typeof value === "string" && value.length <= 132 && CANONICAL_HEX.test(value);
}

function starkSignature(value: unknown): value is StarkSignature {
  return (
    exactObject(value, SIGNATURE_FIELDS) &&
    canonicalFelt(value.r) &&
    canonicalFelt(value.s)
  );
}

function publicEvidence(value: unknown): value is PublicEvidence {
  if (!objectWithAllowedFields(value, EVIDENCE_FIELDS, ["label"])) return false;
  const hasUrl = Object.hasOwn(value, "url");
  const hasContent = Object.hasOwn(value, "content");
  return (
    boundedString(value.label, 1, 180) &&
    (!hasUrl || boundedString(value.url, 1, 2_048)) &&
    (!hasContent || boundedString(value.content, 1, 100_000)) &&
    (hasUrl || hasContent)
  );
}

function publicReportPackage(value: unknown): value is PublicReportPackage {
  return (
    exactObject(value, PUBLIC_PACKAGE_FIELDS) &&
    boundedString(value.title, 1, 180) &&
    boundedString(value.summary, 1, 2_000) &&
    boundedString(value.body, 1, 250_000) &&
    Array.isArray(value.evidence) &&
    value.evidence.length <= 50 &&
    value.evidence.every(publicEvidence)
  );
}

export function isReleasedReportArtifactStructure(
  value: unknown,
): value is ReleasedReportArtifact {
  return (
    exactObject(value, RELEASED_REPORT_FIELDS) &&
    value.version === "canary-released-report-v1" &&
    validArtifactId(value.postId) &&
    validArtifactId(value.reportId) &&
    validArtifactId(value.organizationId) &&
    canonicalFelt(value.reportHash) &&
    canonicalHex(value.authorPublicKey) &&
    starkSignature(value.releaseSignature) &&
    validCanonicalTimestamp(value.publishedAt) &&
    (value.confirmationKind === "chain" || value.confirmationKind === "demo") &&
    publicReportPackage(value.publicPackage)
  );
}

function normalizedWalletIdentity(walletAddress: string): string | null {
  if (!WALLET_ADDRESS.test(walletAddress)) return null;
  try {
    return `0x${BigInt(walletAddress).toString(16)}`;
  } catch {
    return null;
  }
}

function walletSignature(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.length >= 2 &&
    value.length <= 64 &&
    value.every(canonicalFelt)
  );
}

function publicVoteRecord(value: unknown): value is PublicVoteRecord {
  return (
    exactObject(value, VOTE_FIELDS) &&
    validArtifactId(value.postId) &&
    (value.direction === "up" || value.direction === "down") &&
    validArtifactId(value.intentId) &&
    typeof value.walletAddress === "string" &&
    WALLET_ADDRESS.test(value.walletAddress) &&
    walletSignature(value.signature) &&
    validArtifactId(value.chainId) &&
    validCanonicalTimestamp(value.updatedAt)
  );
}

function tipAggregate(value: unknown): value is SignalBatch["tipAggregates"][number] {
  return (
    exactObject(value, TIP_AGGREGATE_FIELDS) &&
    validArtifactId(value.postId) &&
    typeof value.tipBoost === "number" &&
    Number.isFinite(value.tipBoost) &&
    value.tipBoost >= 0 &&
    Array.isArray(value.walletTipPoints) &&
    value.walletTipPoints.every((point) =>
      typeof point === "number" && Number.isInteger(point) && point >= 0 && point <= 5) &&
    typeof value.tipsOpen === "boolean"
  );
}

function signalBatch(value: unknown): value is SignalBatch {
  return (
    exactObject(value, BATCH_FIELDS) &&
    typeof value.sequence === "number" &&
    Number.isSafeInteger(value.sequence) &&
    value.sequence >= 0 &&
    (value.previousBatchSha256 === null ||
      (typeof value.previousBatchSha256 === "string" &&
        CANONICAL_SHA256.test(value.previousBatchSha256))) &&
    validCanonicalTimestamp(value.generatedAt) &&
    Array.isArray(value.votes) &&
    value.votes.every(publicVoteRecord) &&
    Array.isArray(value.tipAggregates) &&
    value.tipAggregates.every(tipAggregate)
  );
}

export function isSignedSignalBatchArtifactStructure(
  value: unknown,
): value is SignedSignalBatchArtifact {
  return (
    exactObject(value, SIGNED_BATCH_FIELDS) &&
    value.version === "canary-signed-signal-batch-v1" &&
    signalBatch(value.batch) &&
    starkSignature(value.attestation)
  );
}

export function buildReleasedReportArtifact(
  input: Omit<ReleasedReportArtifact, "version">,
): ReleasedReportArtifact {
  return {
    version: "canary-released-report-v1",
    postId: input.postId,
    reportId: input.reportId,
    organizationId: input.organizationId,
    reportHash: input.reportHash,
    authorPublicKey: input.authorPublicKey,
    releaseSignature: input.releaseSignature,
    publishedAt: input.publishedAt,
    confirmationKind: input.confirmationKind,
    publicPackage: input.publicPackage,
  };
}

export function validateReleasedReportArtifact(
  artifact: unknown,
  signatureVerifier: SignatureVerifier = verifyStarkSignature,
): boolean {
  try {
    if (!isReleasedReportArtifactStructure(artifact)) return false;
    const messageHash = starkMessageHash(
      publishAuthorizationPayload({
        reportId: artifact.reportId,
        reportHash: artifact.reportHash,
        publicPackageHash: sha256Hex(artifact.publicPackage),
      }),
    );
    return signatureVerifier(
      artifact.authorPublicKey,
      messageHash,
      artifact.releaseSignature,
    );
  } catch {
    return false;
  }
}

export function signalBatchAttestationMessage(batch: SignalBatch): string {
  return starkMessageHash({
    ...CANARY_SIGNAL_BATCH_ATTESTATION_V1,
    batchSha256: sha256Hex(batch),
  });
}

export function buildSignalBatch(input: {
  sequence: number;
  previousSignedArtifact: SignedSignalBatchArtifact | null;
  generatedAt: string;
  votes: SignalBatch["votes"];
  tipAggregates: SignalBatch["tipAggregates"];
}): SignalBatch {
  return {
    sequence: input.sequence,
    previousBatchSha256: input.previousSignedArtifact
      ? sha256Hex(input.previousSignedArtifact)
      : null,
    generatedAt: input.generatedAt,
    votes: input.votes,
    tipAggregates: input.tipAggregates,
  };
}

function hasUniqueSnapshotState(batch: SignalBatch): boolean {
  const voterPostStates = new Set<string>();
  for (const vote of batch.votes) {
    const walletIdentity = normalizedWalletIdentity(vote.walletAddress);
    if (walletIdentity === null) return false;
    const key = `${vote.postId}\u0000${walletIdentity}`;
    if (voterPostStates.has(key)) return false;
    voterPostStates.add(key);
  }

  const aggregatePosts = new Set<string>();
  for (const aggregate of batch.tipAggregates) {
    if (aggregatePosts.has(aggregate.postId)) return false;
    aggregatePosts.add(aggregate.postId);
  }
  return true;
}

export function verifySignedBatchChain(
  artifacts: readonly SignedSignalBatchArtifact[],
  operatorPublicKey: string,
  signatureVerifier: SignatureVerifier = verifyStarkSignature,
): boolean {
  try {
    if (!Array.isArray(artifacts)) return false;
    for (let index = 0; index < artifacts.length; index += 1) {
      const artifact = artifacts[index];
      if (!isSignedSignalBatchArtifactStructure(artifact)) return false;
      const expectedPrevious = index === 0 ? null : sha256Hex(artifacts[index - 1]);
      if (
        artifact.batch.sequence !== index ||
        artifact.batch.previousBatchSha256 !== expectedPrevious ||
        !hasUniqueSnapshotState(artifact.batch) ||
        !signatureVerifier(
          operatorPublicKey,
          signalBatchAttestationMessage(artifact.batch),
          artifact.attestation,
        )
      ) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}
