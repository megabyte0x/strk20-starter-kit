import {
  buildSignalBatch,
  isSignedSignalBatchArtifactStructure,
} from "@/domain/availability";
import { tipBoostForPost, walletTipPoints } from "@/domain/ranking";
import type {
  DatabaseState,
  PublicVoteRecord,
  SignalBatch,
  SignedSignalBatchArtifact,
  VoteRecord,
} from "@/domain/types";

const ARTIFACT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/;
const HEX_FELT = /^0[xX][0-9a-fA-F]+$/;
const CANONICAL_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const STARK_FIELD_PRIME = BigInt(
  "0x800000000000011000000000000000000000000000000000000000000000001",
);

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function validArtifactId(value: unknown): value is string {
  return typeof value === "string" && ARTIFACT_ID.test(value);
}

function validTimestamp(value: unknown): value is string {
  if (typeof value !== "string" || !CANONICAL_TIMESTAMP.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value;
}

function normalizeFelt(value: unknown): string {
  if (typeof value !== "string" || !HEX_FELT.test(value)) {
    throw new Error("Invalid vote proof felt");
  }
  let numeric: bigint;
  try {
    numeric = BigInt(value);
  } catch {
    throw new Error("Invalid vote proof felt");
  }
  if (numeric < 0n || numeric >= STARK_FIELD_PRIME) {
    throw new Error("Invalid vote proof felt");
  }
  return `0x${numeric.toString(16)}`;
}

function normalizeSignature(value: unknown): string[] {
  if (!Array.isArray(value) || value.length < 2 || value.length > 64) {
    throw new Error("Invalid vote proof signature");
  }
  return value.map(normalizeFelt);
}

function hasProofField(value: unknown): boolean {
  return value !== undefined && value !== null;
}

function publicVote(vote: VoteRecord): PublicVoteRecord | null {
  let walletAddress: string | undefined;
  let signature: string[] | undefined;

  if (hasProofField(vote.voterAddress)) {
    try {
      walletAddress = normalizeFelt(vote.voterAddress);
    } catch {
      throw new Error("Invalid vote proof wallet address");
    }
  }
  if (hasProofField(vote.signature)) {
    signature = normalizeSignature(vote.signature);
  }
  if (hasProofField(vote.intentId) && !validArtifactId(vote.intentId)) {
    throw new Error("Invalid vote proof intent ID");
  }
  if (hasProofField(vote.chainId) && !validArtifactId(vote.chainId)) {
    throw new Error("Invalid vote proof chain ID");
  }

  if (
    walletAddress === undefined ||
    signature === undefined ||
    !hasProofField(vote.intentId) ||
    !hasProofField(vote.chainId)
  ) {
    return null;
  }
  if (!validTimestamp(vote.updatedAt)) {
    throw new Error("Invalid vote proof timestamp");
  }

  return {
    postId: vote.postId,
    direction: vote.direction as "up" | "down",
    intentId: vote.intentId as string,
    walletAddress,
    signature,
    chainId: vote.chainId as string,
    updatedAt: vote.updatedAt,
  };
}

function minimumTipByOrganization(state: DatabaseState): Map<string, bigint> {
  const result = new Map<string, bigint>();
  for (const organization of state.organizations) {
    if (result.has(organization.id)) {
      throw new Error(`Duplicate organization ${organization.id}`);
    }
    let minimumTip: bigint;
    try {
      minimumTip = BigInt(organization.minimumTip);
    } catch {
      throw new Error(`Invalid minimum tip for organization ${organization.id}`);
    }
    if (minimumTip <= 0n) {
      throw new Error(`Invalid minimum tip for organization ${organization.id}`);
    }
    result.set(organization.id, minimumTip);
  }
  return result;
}

function tipAggregate(
  state: DatabaseState,
  postId: string,
  minimumTip: bigint,
  tipsOpen: boolean,
): SignalBatch["tipAggregates"][number] {
  const byWallet = new Map<string, bigint>();
  for (const tip of state.tips) {
    if (
      tip.postId !== postId ||
      tip.status !== "confirmed" ||
      !tip.reconciled ||
      tip.confirmationKind !== "chain"
    ) {
      continue;
    }
    let amount: bigint;
    try {
      amount = BigInt(tip.amount);
    } catch {
      throw new Error(`Invalid confirmed tip amount for post ${postId}`);
    }
    if (amount < 0n) {
      throw new Error(`Invalid confirmed tip amount for post ${postId}`);
    }
    byWallet.set(tip.walletId, (byWallet.get(tip.walletId) ?? 0n) + amount);
  }

  const walletTipPoints = [...byWallet.values()]
    .map((amount) => walletTipPointsForAmount(amount, minimumTip))
    .sort((left, right) => left - right);
  const derivedBoost = Math.min(
    25,
    walletTipPoints.reduce((sum, points) => sum + points, 0),
  );
  const rankingBoost = tipBoostForPost(postId, state.tips, minimumTip);
  if (derivedBoost !== rankingBoost) {
    throw new Error(`Tip boost mismatch for post ${postId}`);
  }

  return { postId, tipBoost: rankingBoost, walletTipPoints, tipsOpen };
}

function walletTipPointsForAmount(amount: bigint, minimumTip: bigint): number {
  return walletTipPoints(amount, minimumTip);
}

/** Assemble the complete deterministic public signal state for the next batch. */
export function assembleSignalBatch(
  state: DatabaseState,
  previousSignedArtifact: SignedSignalBatchArtifact | null,
  generatedAt: string,
): SignalBatch {
  if (!validTimestamp(generatedAt)) {
    throw new Error("Invalid signal batch timestamp");
  }
  if (
    previousSignedArtifact !== null &&
    !isSignedSignalBatchArtifactStructure(previousSignedArtifact)
  ) {
    throw new Error("Invalid previous signed signal artifact");
  }

  const sequence = previousSignedArtifact === null
    ? 0
    : previousSignedArtifact.batch.sequence + 1;
  if (!Number.isSafeInteger(sequence)) {
    throw new Error("Signal batch sequence overflow");
  }

  const minimumTips = minimumTipByOrganization(state);
  const anchoredPosts = state.posts
    .filter((post) => post.publicationStatus === "anchored")
    .sort((left, right) => compareText(left.id, right.id));
  const anchoredPostIds = new Set<string>();
  for (const post of anchoredPosts) {
    if (!validArtifactId(post.id) || anchoredPostIds.has(post.id)) {
      throw new Error(`Invalid or duplicate anchored post ${post.id}`);
    }
    anchoredPostIds.add(post.id);
  }

  const votes: PublicVoteRecord[] = [];
  const normalizedVoters = new Set<string>();
  for (const vote of state.votes) {
    if (
      !anchoredPostIds.has(vote.postId) ||
      (vote.direction !== "up" && vote.direction !== "down")
    ) {
      continue;
    }
    const normalized = publicVote(vote);
    if (normalized === null) continue;
    const identity = `${normalized.postId}\u0000${normalized.walletAddress}`;
    if (normalizedVoters.has(identity)) {
      throw new Error(`Duplicate normalized voter for post ${normalized.postId}`);
    }
    normalizedVoters.add(identity);
    votes.push(normalized);
  }
  votes.sort(
    (left, right) =>
      compareText(left.postId, right.postId) ||
      compareText(left.walletAddress, right.walletAddress),
  );

  const tipAggregates = anchoredPosts.map((post) => {
    const minimumTip = minimumTips.get(post.organizationId);
    if (minimumTip === undefined) {
      throw new Error(`Missing organization for anchored post ${post.id}`);
    }
    return tipAggregate(
      state,
      post.id,
      minimumTip,
      post.payoutState !== "closed",
    );
  });

  return buildSignalBatch({
    sequence,
    previousSignedArtifact,
    generatedAt,
    votes,
    tipAggregates,
  });
}
