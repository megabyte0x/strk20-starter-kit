import {
  isSignedSignalBatchArtifactStructure,
  isReleasedReportArtifactStructure,
  validateReleasedReportArtifact,
  verifySignedBatchChain,
} from "./availability";
import {
  canonicalBytes,
  sha256Hex,
  sha256HexBytes,
  walletVoteTypedData,
} from "./canonical";
import { cidV1FromSha256Hex } from "./cid";
import { compareCodeUnits, redditHot } from "./ranking";
import { hash } from "starknet";
import type {
  PublicPostDto,
  PublicVoteRecord,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
} from "./types";

export type FeltInput = string | number | bigint;

export interface ReportPublishedEventInput {
  emitter: FeltInput;
  blockNumber: number;
  transactionHash: FeltInput;
  reportSequence: FeltInput;
  reportIdHash: FeltInput;
  artifactSha256High: FeltInput;
  artifactSha256Low: FeltInput;
  authorPublicKeyHash: FeltInput;
}

export interface BatchAnchoredEventInput {
  emitter: FeltInput;
  blockNumber: number;
  sequence: FeltInput;
  reportCount: FeltInput;
  artifactSha256High: FeltInput;
  artifactSha256Low: FeltInput;
  previousBatchSha256High: FeltInput;
  previousBatchSha256Low: FeltInput;
}

export interface RebuildVerifiedFeedInput {
  helperAddress: FeltInput;
  operatorAttestationPublicKey: FeltInput;
  reportEvents: readonly ReportPublishedEventInput[];
  batchEvents: readonly BatchAnchoredEventInput[];
  sort: "hot" | "new";
  fetchArtifactBytes(cid: string): Promise<Uint8Array>;
  verifyWalletVote(
    vote: PublicVoteRecord,
    typedData: ReturnType<typeof walletVoteTypedData>,
  ): boolean | Promise<boolean>;
}

export class RebuildError extends Error {
  constructor(
    public readonly code: string,
    detail?: string,
  ) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "RebuildError";
  }
}

const STARK_FIELD_PRIME = (1n << 251n) + (17n << 192n) + 1n;
const U128_MAX = (1n << 128n) - 1n;
const U64_MAX = (1n << 64n) - 1n;
const ZERO_SHA256 = `0x${"0".repeat(64)}`;

function fail(code: string, detail?: string): never {
  throw new RebuildError(code, detail);
}

function normalizeInteger(
  value: FeltInput,
  label: string,
  maximum: bigint = STARK_FIELD_PRIME - 1n,
): bigint {
  let normalized: bigint;
  try {
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) fail("INVALID_NUMERIC_INPUT", label);
      normalized = BigInt(value);
    } else if (typeof value === "bigint") {
      normalized = value;
    } else {
      if (!/^0[xX][0-9a-fA-F]+$/.test(value)) {
        fail("INVALID_NUMERIC_INPUT", label);
      }
      normalized = BigInt(value);
    }
  } catch (error) {
    if (error instanceof RebuildError) throw error;
    fail("INVALID_NUMERIC_INPUT", label);
  }
  if (normalized < 0n || normalized > maximum) {
    fail("NUMERIC_INPUT_OUT_OF_RANGE", label);
  }
  return normalized;
}

function normalizeNonzeroFelt(value: FeltInput, label: string): bigint {
  const normalized = normalizeInteger(value, label);
  if (normalized === 0n) fail("ZERO_FELT_NOT_ALLOWED", label);
  return normalized;
}

function normalizeBlockNumber(value: unknown, label: string): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    Object.is(value, -0)
  ) {
    fail("INVALID_BLOCK_NUMBER", label);
  }
  return value;
}

function digestFromPair(high: FeltInput, low: FeltInput, label: string): string {
  const normalizedHigh = normalizeInteger(high, `${label}.high`, U128_MAX);
  const normalizedLow = normalizeInteger(low, `${label}.low`, U128_MAX);
  return `0x${normalizedHigh.toString(16).padStart(32, "0")}${normalizedLow
    .toString(16)
    .padStart(32, "0")}`;
}

function canonicalBatchInteger(
  value: FeltInput,
  label: string,
  maximum: bigint,
): bigint {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/.test(value)) {
    fail("NONCANONICAL_BATCH_NUMERIC_INPUT", label);
  }
  return normalizeInteger(value, label, maximum);
}

function batchDigestFromPair(high: FeltInput, low: FeltInput, label: string): string {
  const normalizedHigh = canonicalBatchInteger(high, `${label}.high`, U128_MAX);
  const normalizedLow = canonicalBatchInteger(low, `${label}.low`, U128_MAX);
  return `0x${normalizedHigh.toString(16).padStart(32, "0")}${normalizedLow
    .toString(16)
    .padStart(32, "0")}`;
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

async function readExactJsonArtifact(
  digest: string,
  kind: "REPORT" | "BATCH",
  fetchArtifactBytes: (cid: string) => Promise<Uint8Array>,
): Promise<unknown> {
  const bytes = await fetchArtifactBytes(cidV1FromSha256Hex(digest));
  if (!(bytes instanceof Uint8Array)) fail(`${kind}_ARTIFACT_NOT_BYTES`);
  if (sha256HexBytes(bytes) !== digest) fail(`${kind}_ARTIFACT_DIGEST_MISMATCH`);

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail(`INVALID_${kind}_ARTIFACT_JSON`);
  }
  if (!bytesEqual(canonicalBytes(parsed), bytes)) {
    fail(`NONCANONICAL_${kind}_ARTIFACT`);
  }
  return parsed;
}

interface NormalizedReportEvent {
  blockNumber: number;
  transactionHash: string;
  reportSequence: number;
  reportIdHash: bigint;
  artifactSha256: string;
  authorPublicKeyHash: bigint;
}

function normalizeReportEvents(
  events: readonly ReportPublishedEventInput[],
  helperAddress: bigint,
): NormalizedReportEvent[] {
  const seen = new Set<string>();
  const sequences = new Set<number>();
  const normalized = events.map((event, index) => {
    if (normalizeInteger(event.emitter, `reportEvents[${index}].emitter`) !== helperAddress) {
      fail("REPORT_EVENT_HELPER_MISMATCH", String(index));
    }
    const reportIdHash = normalizeInteger(
      event.reportIdHash,
      `reportEvents[${index}].reportIdHash`,
    );
    const key = reportIdHash.toString(16);
    if (seen.has(key)) {
      fail("DUPLICATE_REPORT_PUBLICATION", `report_id_hash=0x${key}`);
    }
    seen.add(key);
    const reportSequenceValue = normalizeInteger(
      event.reportSequence,
      `reportEvents[${index}].reportSequence`,
      U64_MAX,
    );
    if (reportSequenceValue > BigInt(Number.MAX_SAFE_INTEGER)) {
      fail("NUMERIC_INPUT_OUT_OF_RANGE", `reportEvents[${index}].reportSequence`);
    }
    const reportSequence = Number(reportSequenceValue);
    if (sequences.has(reportSequence)) {
      fail("DUPLICATE_REPORT_SEQUENCE", String(reportSequence));
    }
    sequences.add(reportSequence);
    return {
      blockNumber: normalizeBlockNumber(
        event.blockNumber,
        `reportEvents[${index}].blockNumber`,
      ),
      transactionHash: `0x${normalizeNonzeroFelt(
        event.transactionHash,
        `reportEvents[${index}].transactionHash`,
      ).toString(16)}`,
      reportSequence,
      reportIdHash,
      artifactSha256: digestFromPair(
        event.artifactSha256High,
        event.artifactSha256Low,
        `reportEvents[${index}].artifactSha256`,
      ),
      authorPublicKeyHash: normalizeInteger(
        event.authorPublicKeyHash,
        `reportEvents[${index}].authorPublicKeyHash`,
      ),
    };
  });
  normalized.sort((left, right) => left.reportSequence - right.reportSequence);
  normalized.forEach((event, index) => {
    if (event.reportSequence !== index) {
      fail("REPORT_SEQUENCE_GAP", `expected=${index},actual=${event.reportSequence}`);
    }
    if (index > 0 && event.blockNumber < normalized[index - 1].blockNumber) {
      fail("REPORT_BLOCK_CHRONOLOGY", `sequence=${event.reportSequence}`);
    }
  });
  return normalized;
}

async function rebuildReports(
  events: readonly NormalizedReportEvent[],
  fetchArtifactBytes: (cid: string) => Promise<Uint8Array>,
): Promise<Array<{
  artifact: ReleasedReportArtifact;
  releasedArtifactCid: string;
  transactionHash: string;
  blockNumber: number;
  reportSequence: number;
}>> {
  const artifacts: Array<{
    artifact: ReleasedReportArtifact;
    releasedArtifactCid: string;
    transactionHash: string;
    blockNumber: number;
    reportSequence: number;
  }> = [];
  const postIds = new Set<string>();
  for (const event of events) {
    const parsed = await readExactJsonArtifact(
      event.artifactSha256,
      "REPORT",
      fetchArtifactBytes,
    );
    if (!isReleasedReportArtifactStructure(parsed)) fail("INVALID_REPORT_ARTIFACT_SHAPE");
    if (parsed.confirmationKind !== "chain") fail("REPORT_NOT_CHAIN_CONFIRMED");
    if (BigInt(hash.starknetKeccak(parsed.reportId)) !== event.reportIdHash) {
      fail("REPORT_ID_HASH_MISMATCH", parsed.reportId);
    }
    if (BigInt(hash.starknetKeccak(parsed.authorPublicKey)) !== event.authorPublicKeyHash) {
      fail("AUTHOR_PUBLIC_KEY_HASH_MISMATCH", parsed.reportId);
    }
    if (!validateReleasedReportArtifact(parsed)) {
      fail("INVALID_AUTHOR_RELEASE_SIGNATURE", parsed.reportId);
    }
    if (postIds.has(parsed.postId)) fail("DUPLICATE_POST_ID", parsed.postId);
    postIds.add(parsed.postId);
    artifacts.push({
      artifact: parsed,
      releasedArtifactCid: cidV1FromSha256Hex(event.artifactSha256),
      transactionHash: event.transactionHash,
      blockNumber: event.blockNumber,
      reportSequence: event.reportSequence,
    });
  }
  return artifacts;
}

interface NormalizedBatchEvent {
  blockNumber: number;
  sequence: bigint;
  reportCount: number;
  artifactSha256: string;
  previousBatchSha256: string;
}

function normalizeBatchEvents(
  events: readonly BatchAnchoredEventInput[],
  helperAddress: bigint,
): NormalizedBatchEvent[] {
  const sequences = new Set<string>();
  const normalized = events.map((event, index) => {
    if (
      canonicalBatchInteger(
        event.emitter,
        `batchEvents[${index}].emitter`,
        STARK_FIELD_PRIME - 1n,
      ) !== helperAddress
    ) {
      fail("BATCH_EVENT_HELPER_MISMATCH", String(index));
    }
    const sequence = canonicalBatchInteger(
      event.sequence,
      `batchEvents[${index}].sequence`,
      U64_MAX,
    );
    const sequenceKey = sequence.toString(10);
    if (sequences.has(sequenceKey)) fail("DUPLICATE_BATCH_SEQUENCE", sequenceKey);
    sequences.add(sequenceKey);
    const reportCountValue = canonicalBatchInteger(
      event.reportCount,
      `batchEvents[${index}].reportCount`,
      U64_MAX,
    );
    if (reportCountValue > BigInt(Number.MAX_SAFE_INTEGER)) {
      fail("NUMERIC_INPUT_OUT_OF_RANGE", `batchEvents[${index}].reportCount`);
    }
    return {
      blockNumber: normalizeBlockNumber(
        event.blockNumber,
        `batchEvents[${index}].blockNumber`,
      ),
      sequence,
      reportCount: Number(reportCountValue),
      artifactSha256: batchDigestFromPair(
        event.artifactSha256High,
        event.artifactSha256Low,
        `batchEvents[${index}].artifactSha256`,
      ),
      previousBatchSha256: batchDigestFromPair(
        event.previousBatchSha256High,
        event.previousBatchSha256Low,
        `batchEvents[${index}].previousBatchSha256`,
      ),
    };
  }).sort((left, right) => left.sequence < right.sequence ? -1 : 1);

  normalized.forEach((event, index) => {
    if (event.sequence !== BigInt(index)) {
      fail("BATCH_SEQUENCE_GAP", `expected=${index},actual=${event.sequence}`);
    }
    if (index === 0 && event.previousBatchSha256 !== ZERO_SHA256) {
      fail("BATCH_EVENT_NONZERO_GENESIS_PREVIOUS");
    }
    if (index > 0 && event.blockNumber < normalized[index - 1].blockNumber) {
      fail("BATCH_BLOCK_CHRONOLOGY", `sequence=${event.sequence}`);
    }
    if (index > 0 && event.reportCount < normalized[index - 1].reportCount) {
      fail("BATCH_REPORT_FRONTIER_REWIND", `sequence=${event.sequence}`);
    }
  });
  return normalized;
}

async function rebuildBatches(
  events: readonly NormalizedBatchEvent[],
  operatorPublicKey: bigint,
  reportSequenceByPostId: ReadonlyMap<string, number>,
  fetchArtifactBytes: (cid: string) => Promise<Uint8Array>,
  verifyWalletVote: RebuildVerifiedFeedInput["verifyWalletVote"],
): Promise<SignedSignalBatchArtifact[]> {
  const artifacts: SignedSignalBatchArtifact[] = [];
  for (const event of events) {
    const parsed = await readExactJsonArtifact(
      event.artifactSha256,
      "BATCH",
      fetchArtifactBytes,
    );
    if (!isSignedSignalBatchArtifactStructure(parsed)) fail("INVALID_BATCH_ARTIFACT_SHAPE");
    if (BigInt(parsed.batch.sequence) !== event.sequence) {
      fail("BATCH_ARTIFACT_SEQUENCE_MISMATCH", String(event.sequence));
    }
    if (parsed.batch.reportCount !== event.reportCount) {
      fail("BATCH_ARTIFACT_REPORT_FRONTIER_MISMATCH", String(event.sequence));
    }
    if (event.reportCount > reportSequenceByPostId.size) {
      fail("BATCH_REPORT_FRONTIER_OUT_OF_RANGE", String(event.reportCount));
    }
    const previousArtifact = artifacts.at(-1);
    const expectedPrevious = previousArtifact ? sha256Hex(previousArtifact) : null;
    if (parsed.batch.previousBatchSha256 !== expectedPrevious) {
      fail("BATCH_ARTIFACT_PREVIOUS_MISMATCH", String(event.sequence));
    }
    const expectedEventPrevious = expectedPrevious ?? ZERO_SHA256;
    if (event.previousBatchSha256 !== expectedEventPrevious) {
      fail("BATCH_EVENT_PREVIOUS_MISMATCH", String(event.sequence));
    }

    const voterPostStates = new Set<string>();
    for (const vote of parsed.batch.votes) {
      const reportSequence = reportSequenceByPostId.get(vote.postId);
      if (reportSequence === undefined) fail("UNKNOWN_VOTE_POST", vote.postId);
      if (reportSequence >= event.reportCount) fail("VOTE_OUTSIDE_REPORT_FRONTIER", vote.postId);
      const walletAddress = normalizeNonzeroFelt(
        vote.walletAddress,
        `batch[${event.sequence}].vote.walletAddress`,
      );
      const stateKey = `${vote.postId}\u0000${walletAddress.toString(16)}`;
      if (voterPostStates.has(stateKey)) {
        fail("DUPLICATE_VOTER_POST_STATE", `${vote.postId}:${vote.walletAddress}`);
      }
      voterPostStates.add(stateKey);
    }

    const tipPosts = new Set<string>();
    for (const aggregate of parsed.batch.tipAggregates) {
      const reportSequence = reportSequenceByPostId.get(aggregate.postId);
      if (reportSequence === undefined) {
        fail("UNKNOWN_TIP_AGGREGATE_POST", aggregate.postId);
      }
      if (reportSequence >= event.reportCount) {
        fail("TIP_AGGREGATE_OUTSIDE_REPORT_FRONTIER", aggregate.postId);
      }
      if (tipPosts.has(aggregate.postId)) {
        fail("DUPLICATE_TIP_AGGREGATE_POST", aggregate.postId);
      }
      tipPosts.add(aggregate.postId);
    }
    for (const [postId, reportSequence] of reportSequenceByPostId) {
      if (reportSequence < event.reportCount && !tipPosts.has(postId)) {
        fail("INCOMPLETE_BATCH_REPORT_FRONTIER", postId);
      }
    }
    artifacts.push(parsed);
  }

  if (!verifySignedBatchChain(artifacts, `0x${operatorPublicKey.toString(16)}`)) {
    fail("INVALID_SIGNED_BATCH_CHAIN");
  }
  for (const artifact of artifacts) {
    for (const vote of artifact.batch.votes) {
      const typedData = walletVoteTypedData({
        postId: vote.postId,
        direction: vote.direction,
        intentId: vote.intentId,
        chainId: vote.chainId,
      });
      let valid = false;
      try {
        valid = await verifyWalletVote(vote, typedData);
      } catch {
        valid = false;
      }
      if (!valid) fail("INVALID_WALLET_VOTE_SIGNATURE", vote.intentId);
    }
  }
  return artifacts;
}

export async function rebuildVerifiedFeed(
  input: RebuildVerifiedFeedInput,
): Promise<PublicPostDto[]> {
  const helperAddress = normalizeNonzeroFelt(input.helperAddress, "helperAddress");
  const operatorPublicKey = normalizeNonzeroFelt(
    input.operatorAttestationPublicKey,
    "operatorAttestationPublicKey",
  );
  const reportEvents = normalizeReportEvents(input.reportEvents, helperAddress);
  const artifacts = await rebuildReports(reportEvents, input.fetchArtifactBytes);
  const batchEvents = normalizeBatchEvents(input.batchEvents, helperAddress);
  for (const event of batchEvents) {
    if (event.reportCount > artifacts.length) {
      fail("BATCH_REPORT_FRONTIER_OUT_OF_RANGE", String(event.reportCount));
    }
    if (
      event.reportCount > 0 &&
      artifacts[event.reportCount - 1].blockNumber > event.blockNumber
    ) {
      fail("BATCH_REPORT_FRONTIER_FROM_FUTURE", String(event.reportCount));
    }
  }
  const batches = await rebuildBatches(
    batchEvents,
    operatorPublicKey,
    new Map(artifacts.map(({ artifact, reportSequence }) => [artifact.postId, reportSequence])),
    input.fetchArtifactBytes,
    input.verifyWalletVote,
  );
  const latestBatch = batches.at(-1)?.batch;

  const posts = artifacts.map<PublicPostDto>(({ artifact, releasedArtifactCid, transactionHash, reportSequence }) => {
    const insideFrontier = latestBatch !== undefined && reportSequence < latestBatch.reportCount;
    const votes = insideFrontier
      ? latestBatch.votes.filter((vote) => vote.postId === artifact.postId)
      : [];
    const upvotes = votes.filter((vote) => vote.direction === "up").length;
    const downvotes = votes.filter((vote) => vote.direction === "down").length;
    const netVotes = upvotes - downvotes;
    const aggregate = insideFrontier
      ? latestBatch.tipAggregates.find((row) => row.postId === artifact.postId)
      : undefined;
    const supportScore = netVotes + (aggregate?.tipBoost ?? 0);
    return {
      id: artifact.postId,
      reportId: artifact.reportId,
      organizationId: artifact.organizationId,
      publicPackage: artifact.publicPackage,
      publishedAt: artifact.publishedAt,
      confirmationKind: "chain",
      upvotes,
      downvotes,
      netVotes,
      supportScore,
      hotScore: redditHot(supportScore, artifact.publishedAt),
      tipsOpen: aggregate?.tipsOpen ?? true,
      publicationStatus: "anchored",
      releasedArtifactCid,
      anchor: {
        transactionHash,
        replication: "replicated",
        verification: "anchored",
      },
    };
  });
  posts.sort((left, right) => input.sort === "new"
    ? compareCodeUnits(right.publishedAt, left.publishedAt) ||
      compareCodeUnits(left.id, right.id)
    : right.hotScore - left.hotScore ||
      compareCodeUnits(right.publishedAt, left.publishedAt) ||
      compareCodeUnits(left.id, right.id));
  return posts;
}
