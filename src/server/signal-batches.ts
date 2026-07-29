import { randomUUID } from "node:crypto";
import { link, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { ec, num } from "starknet";
import { anchorBatchCalldata } from "@/contracts/canaryPublication";
import {
  buildSignalBatch,
  isSignedSignalBatchArtifactStructure,
  signalBatchAttestationMessage,
} from "@/domain/availability";
import { canonicalJson, sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import { tipBoostForPost, walletTipPoints } from "@/domain/ranking";
import { verifyStarkSignature } from "@/domain/signatures";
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
const U64_MAX = (1n << 64n) - 1n;
const STAGE_VERSION = "canary-staged-signal-batch-v1" as const;
const STAGE_FIELDS = [
  "version",
  "helperAddress",
  "operatorAttestationPublicKey",
  "artifact",
  "artifactSha256",
  "artifactCid",
] as const;
const PROCESS_STAGE_QUEUES = new Map<string, Promise<void>>();

export type StarkFeltInput = string | number | bigint;

export interface StagedSignalBatchRecord {
  version: typeof STAGE_VERSION;
  helperAddress: string;
  operatorAttestationPublicKey: string;
  artifact: SignedSignalBatchArtifact;
  artifactSha256: string;
  artifactCid: string;
}

export interface SignalBatchAnchorCall {
  contractAddress: string;
  entrypoint: "anchor_batch";
  calldata: readonly [string, string, string];
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function exactObject(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const allowed = new Set(fields);
  const keys = Reflect.ownKeys(value);
  return keys.length === fields.length && keys.every(
    (key) =>
      typeof key === "string" &&
      allowed.has(key) &&
      Object.prototype.propertyIsEnumerable.call(value, key),
  );
}

function normalizedFelt(
  value: StarkFeltInput,
  label: string,
  options: { nonzero?: boolean; maximum?: bigint } = {},
): string {
  if (
    (typeof value === "string" && !HEX_FELT.test(value)) ||
    (typeof value !== "string" && typeof value !== "number" && typeof value !== "bigint") ||
    (typeof value === "number" && (!Number.isSafeInteger(value) || value < 0))
  ) {
    throw new Error(`Invalid ${label}`);
  }
  let numeric: bigint;
  try {
    numeric = BigInt(value);
  } catch {
    throw new Error(`Invalid ${label}`);
  }
  if (
    numeric < 0n ||
    numeric >= STARK_FIELD_PRIME ||
    numeric > (options.maximum ?? STARK_FIELD_PRIME - 1n) ||
    (options.nonzero === true && numeric === 0n)
  ) {
    throw new Error(`Invalid ${label}`);
  }
  return `0x${numeric.toString(16)}`;
}

export function normalizeNonzeroStarkFieldElement(
  value: StarkFeltInput,
  label: string,
): string {
  return normalizedFelt(value, label, { nonzero: true });
}

export function normalizeStarkCurvePrivateKey(
  value: StarkFeltInput,
  label: string,
): string {
  const normalized = normalizedFelt(value, label, { nonzero: true });
  if (BigInt(normalized) >= BigInt(ec.starkCurve.CURVE.n)) {
    throw new Error(`Invalid ${label}`);
  }
  return normalized;
}

function validPrivateKey(value: string): string {
  return normalizeStarkCurvePrivateKey(value, "operator attestation private key");
}

/** Derive the canonical Stark public key used by the helper view. */
export function deriveOperatorAttestationPublicKey(privateKey: string): string {
  const secret = validPrivateKey(privateKey);
  return normalizedFelt(
    ec.starkCurve.getStarkKey(secret),
    "derived operator attestation public key",
    { nonzero: true },
  );
}

/** Require the local signing key to be the exact key configured on-chain. */
export function assertOperatorAttestationPublicKey(
  privateKey: string,
  helperPublicKey: StarkFeltInput,
): string {
  const derived = deriveOperatorAttestationPublicKey(privateKey);
  const configured = normalizedFelt(
    helperPublicKey,
    "helper operator attestation public key",
    { nonzero: true },
  );
  if (derived !== configured) {
    throw new Error("Operator attestation public key mismatch");
  }
  return derived;
}

/** Sign the Task 2 domain-separated batch message with canonical signature felts. */
export function signSignalBatch(
  batch: SignalBatch,
  privateKey: string,
): SignedSignalBatchArtifact {
  const secret = validPrivateKey(privateKey);
  const signature = ec.starkCurve.sign(signalBatchAttestationMessage(batch), secret);
  const artifact: SignedSignalBatchArtifact = {
    version: "canary-signed-signal-batch-v1",
    batch,
    attestation: {
      r: num.toHex(signature.r),
      s: num.toHex(signature.s),
    },
  };
  if (!isSignedSignalBatchArtifactStructure(artifact)) {
    throw new Error("Invalid signed signal batch artifact");
  }
  return artifact;
}

export function decideSignalBatchSequence(
  helperNextSequence: StarkFeltInput,
  stagedSequence: number,
): "submit" | "recover" {
  if (!Number.isSafeInteger(stagedSequence) || stagedSequence < 0) {
    throw new Error("Invalid staged signal batch sequence");
  }
  const helperSequence = BigInt(
    normalizedFelt(helperNextSequence, "helper next batch sequence", { maximum: U64_MAX }),
  );
  const staged = BigInt(stagedSequence);
  if (helperSequence === staged) return "submit";
  if (helperSequence === staged + 1n) return "recover";
  throw new Error(
    `Signal batch reconciliation required: helper sequence ${helperSequence} does not match staged sequence ${staged}`,
  );
}

export function buildSignalBatchAnchorCall(
  helperAddress: StarkFeltInput,
  sequence: StarkFeltInput,
  signedArtifactSha256: string,
): SignalBatchAnchorCall {
  return {
    contractAddress: normalizedFelt(helperAddress, "publication helper address", {
      nonzero: true,
    }),
    entrypoint: "anchor_batch",
    calldata: anchorBatchCalldata(sequence, signedArtifactSha256),
  };
}

function serializedStageOperation<T>(stagePath: string, operation: () => Promise<T>): Promise<T> {
  const key = path.normalize(path.resolve(stagePath));
  const predecessor = PROCESS_STAGE_QUEUES.get(key) ?? Promise.resolve();
  const run = predecessor.then(operation);
  const tail = run.then(() => undefined, () => undefined);
  PROCESS_STAGE_QUEUES.set(key, tail);
  return run.finally(() => {
    if (PROCESS_STAGE_QUEUES.get(key) === tail) PROCESS_STAGE_QUEUES.delete(key);
  });
}

function snapshotArtifact(value: unknown): SignedSignalBatchArtifact {
  if (!isSignedSignalBatchArtifactStructure(value)) {
    throw new Error("Malformed staged signal batch");
  }
  const snapshot = JSON.parse(canonicalJson(value)) as unknown;
  if (!isSignedSignalBatchArtifactStructure(snapshot)) {
    throw new Error("Malformed staged signal batch");
  }
  return snapshot;
}

/** Crash-safe, non-finalized staging under `<dataDir>/batches/staged.json`. */
export class FileSignalBatchStageStore {
  private readonly stagePath: string;
  private readonly helperAddress: string;
  private readonly operatorPublicKey: string;

  constructor(
    dataDirectory: string,
    helperAddress: StarkFeltInput,
    operatorAttestationPublicKey: StarkFeltInput,
  ) {
    this.stagePath = path.join(
      path.normalize(path.resolve(dataDirectory)),
      "batches",
      "staged.json",
    );
    this.helperAddress = normalizedFelt(helperAddress, "publication helper address", {
      nonzero: true,
    });
    this.operatorPublicKey = normalizedFelt(
      operatorAttestationPublicKey,
      "operator attestation public key",
      { nonzero: true },
    );
  }

  load(
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): Promise<StagedSignalBatchRecord | null> {
    return this.serialized(() => this.readStage(previousFinalizedArtifact));
  }

  stage(
    artifactInput: SignedSignalBatchArtifact,
    artifactCid: string,
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): Promise<StagedSignalBatchRecord> {
    const artifact = snapshotArtifact(artifactInput);
    return this.serialized(async () => {
      const existing = await this.readStage(previousFinalizedArtifact);
      if (existing !== null) return existing;

      const record = this.makeRecord(artifact, artifactCid, previousFinalizedArtifact);
      const temporaryPath = `${this.stagePath}.${process.pid}.${randomUUID()}.tmp`;
      await mkdir(path.dirname(this.stagePath), { recursive: true });
      try {
        await writeFile(temporaryPath, canonicalJson(record), {
          encoding: "utf8",
          mode: 0o600,
          flag: "wx",
        });
        try {
          await link(temporaryPath, this.stagePath);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
          const winner = await this.readStage(previousFinalizedArtifact);
          if (winner === null) throw new Error("Failed to preserve staged signal batch");
          return winner;
        }
        return record;
      } finally {
        await rm(temporaryPath, { force: true }).catch(() => undefined);
      }
    });
  }

  clearExact(artifactSha256: string): Promise<void> {
    return this.serialized(async () => {
      const record = await this.readStage(undefined);
      if (record === null) return;
      if (record.artifactSha256 !== artifactSha256) {
        throw new Error("Refusing to clear a different staged signal batch");
      }
      await rm(this.stagePath);
    });
  }

  private serialized<T>(operation: () => Promise<T>): Promise<T> {
    return serializedStageOperation(this.stagePath, operation);
  }

  private makeRecord(
    artifact: SignedSignalBatchArtifact,
    artifactCid: string,
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): StagedSignalBatchRecord {
    this.validateArtifactLink(artifact, previousFinalizedArtifact);
    if (
      !verifyStarkSignature(
        this.operatorPublicKey,
        signalBatchAttestationMessage(artifact.batch),
        artifact.attestation,
      )
    ) {
      throw new Error("Invalid staged signal batch attestation");
    }
    const artifactSha256 = sha256Hex(artifact);
    if (artifactCid !== cidV1FromSha256Hex(artifactSha256)) {
      throw new Error("Staged signal batch CID mismatch");
    }
    return {
      version: STAGE_VERSION,
      helperAddress: this.helperAddress,
      operatorAttestationPublicKey: this.operatorPublicKey,
      artifact,
      artifactSha256,
      artifactCid,
    };
  }

  private async readStage(
    previousFinalizedArtifact: SignedSignalBatchArtifact | null | undefined,
  ): Promise<StagedSignalBatchRecord | null> {
    let raw: string;
    try {
      raw = await readFile(this.stagePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }

    try {
      const value = JSON.parse(raw) as unknown;
      if (!exactObject(value, STAGE_FIELDS) || canonicalJson(value) !== raw) {
        throw new Error("Malformed staged signal batch");
      }
      const candidate = value as unknown as StagedSignalBatchRecord;
      const artifact = snapshotArtifact(candidate.artifact);
      if (
        candidate.version !== STAGE_VERSION ||
        candidate.helperAddress !== this.helperAddress ||
        candidate.operatorAttestationPublicKey !== this.operatorPublicKey ||
        candidate.artifactSha256 !== sha256Hex(artifact) ||
        candidate.artifactCid !== cidV1FromSha256Hex(candidate.artifactSha256) ||
        !verifyStarkSignature(
          this.operatorPublicKey,
          signalBatchAttestationMessage(artifact.batch),
          artifact.attestation,
        )
      ) {
        throw new Error("Malformed staged signal batch");
      }
      if (previousFinalizedArtifact !== undefined) {
        if (
          previousFinalizedArtifact !== null &&
          candidate.artifactSha256 === sha256Hex(previousFinalizedArtifact) &&
          canonicalJson(artifact) === canonicalJson(previousFinalizedArtifact)
        ) {
          await this.removeObservedStage(raw);
          return null;
        }
        this.validateArtifactLink(artifact, previousFinalizedArtifact);
      }
      return candidate;
    } catch (error) {
      if (
        error instanceof Error &&
        error.message === "Staged signal batch does not follow latest finalized artifact"
      ) {
        throw error;
      }
      throw new Error("Malformed staged signal batch", { cause: error });
    }
  }

  private async removeObservedStage(observedRaw: string): Promise<void> {
    const quarantinePath = `${this.stagePath}.${process.pid}.${randomUUID()}.clearing`;
    try {
      await rename(this.stagePath, quarantinePath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }

    const movedRaw = await readFile(quarantinePath, "utf8");
    if (movedRaw !== observedRaw) {
      try {
        await link(quarantinePath, this.stagePath);
        await rm(quarantinePath);
      } catch (error) {
        throw new Error("Staged signal batch changed during exact cleanup", {
          cause: error,
        });
      }
      throw new Error("Staged signal batch changed during exact cleanup");
    }
    await rm(quarantinePath);
  }

  private validateArtifactLink(
    artifact: SignedSignalBatchArtifact,
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): void {
    const expectedSequence = previousFinalizedArtifact === null
      ? 0
      : previousFinalizedArtifact.batch.sequence + 1;
    const expectedPrevious = previousFinalizedArtifact === null
      ? null
      : sha256Hex(previousFinalizedArtifact);
    if (
      artifact.batch.sequence !== expectedSequence ||
      artifact.batch.previousBatchSha256 !== expectedPrevious
    ) {
      throw new Error("Staged signal batch does not follow latest finalized artifact");
    }
  }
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
