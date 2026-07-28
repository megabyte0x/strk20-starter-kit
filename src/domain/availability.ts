import {
  publishAuthorizationPayload,
  sha256Hex,
  starkMessageHash,
} from "./canonical";
import { verifyStarkSignature } from "./signatures";
import type {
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
const WALLET_ADDRESS = /^0x[0-9a-f]+$/i;

function validArtifactId(value: string): boolean {
  return ARTIFACT_ID.test(value);
}

function validCanonicalTimestamp(value: string): boolean {
  if (!CANONICAL_TIMESTAMP.test(value)) return false;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString() === value;
}

function normalizedWalletIdentity(walletAddress: string): string | null {
  if (!WALLET_ADDRESS.test(walletAddress)) return null;
  try {
    return `0x${BigInt(walletAddress).toString(16)}`;
  } catch {
    return null;
  }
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
  artifact: ReleasedReportArtifact,
  signatureVerifier: SignatureVerifier = verifyStarkSignature,
): boolean {
  if (
    artifact.version !== "canary-released-report-v1" ||
    !validArtifactId(artifact.postId) ||
    !validArtifactId(artifact.reportId) ||
    !validArtifactId(artifact.organizationId) ||
    !validCanonicalTimestamp(artifact.publishedAt) ||
    (artifact.confirmationKind !== "chain" && artifact.confirmationKind !== "demo")
  ) {
    return false;
  }

  const messageHash = starkMessageHash(
    publishAuthorizationPayload({
      reportId: artifact.reportId,
      reportHash: artifact.reportHash,
      publicPackageHash: sha256Hex(artifact.publicPackage),
    }),
  );

  try {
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
    for (let index = 0; index < artifacts.length; index += 1) {
      const artifact = artifacts[index];
      const expectedPrevious = index === 0 ? null : sha256Hex(artifacts[index - 1]);
      if (
        artifact.version !== "canary-signed-signal-batch-v1" ||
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
