import { randomUUID } from "node:crypto";
import { link, mkdir, readFile, rm, writeFile } from "node:fs/promises";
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
const SUBMITTED_VERSION = "canary-submitted-signal-batch-v1" as const;
const STAGE_FIELDS = [
  "version",
  "helperAddress",
  "operatorAttestationPublicKey",
  "artifact",
  "artifactSha256",
  "artifactCid",
] as const;
const SUBMITTED_FIELDS = [
  "version",
  "helperAddress",
  "sequence",
  "artifactSha256",
  "transactionHash",
] as const;

export type StarkFeltInput = string | number | bigint;

export interface StagedSignalBatchRecord {
  version: typeof STAGE_VERSION;
  helperAddress: string;
  operatorAttestationPublicKey: string;
  artifact: SignedSignalBatchArtifact;
  artifactSha256: string;
  artifactCid: string;
}

export interface SubmittedSignalBatchRecord {
  version: typeof SUBMITTED_VERSION;
  helperAddress: string;
  sequence: number;
  artifactSha256: string;
  transactionHash: string;
}

export interface FinalizedSignalBatchEvidence {
  artifact: SignedSignalBatchArtifact;
  transactionHash: StarkFeltInput;
}

export interface SignalBatchAnchorCall {
  contractAddress: string;
  entrypoint: "anchor_batch";
  calldata: readonly [string, string, string, string];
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
  reportCount: StarkFeltInput,
  signedArtifactSha256: string,
): SignalBatchAnchorCall {
  return {
    contractAddress: normalizedFelt(helperAddress, "publication helper address", {
      nonzero: true,
    }),
    entrypoint: "anchor_batch",
    calldata: anchorBatchCalldata(sequence, reportCount, signedArtifactSha256),
  };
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

/** Immutable crash-safe staging under `<dataDir>/batches/staged/<sequence>.json`. */
export class FileSignalBatchStageStore {
  private readonly stageDirectory: string;
  private readonly helperAddress: string;
  private readonly operatorPublicKey: string;

  constructor(
    dataDirectory: string,
    helperAddress: StarkFeltInput,
    operatorAttestationPublicKey: StarkFeltInput,
  ) {
    this.stageDirectory = path.join(
      path.normalize(path.resolve(dataDirectory)),
      "batches",
      "staged",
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
    const sequence = this.expectedNextSequence(previousFinalizedArtifact);
    return this.readStage(this.pathForSequence(sequence), sequence, previousFinalizedArtifact);
  }

  async stage(
    artifactInput: SignedSignalBatchArtifact,
    artifactCid: string,
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): Promise<StagedSignalBatchRecord> {
    const artifact = snapshotArtifact(artifactInput);
    const record = this.makeRecord(artifact, artifactCid, previousFinalizedArtifact);
    const sequence = record.artifact.batch.sequence;
    const stagePath = this.pathForSequence(sequence);
    const temporaryPath = path.join(
      this.stageDirectory,
      `.${sequence}.${process.pid}.${randomUUID()}.tmp`,
    );
    await mkdir(this.stageDirectory, { recursive: true });
    try {
      await writeFile(temporaryPath, canonicalJson(record), {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
      });

      for (;;) {
        try {
          await link(temporaryPath, stagePath);
          return record;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
          const winner = await this.readStage(
            stagePath,
            sequence,
            previousFinalizedArtifact,
          );
          if (winner !== null) return winner;
        }
      }
    } finally {
      await rm(temporaryPath, { force: true }).catch(() => undefined);
    }
  }

  async clearExact(sequence: number, artifactSha256: string): Promise<void> {
    const stagePath = this.pathForSequence(sequence);
    const record = await this.readStage(stagePath, sequence, undefined);
    if (record === null) return;
    if (record.artifactSha256 !== artifactSha256) {
      throw new Error("Refusing to clear a different staged signal batch");
    }
    await rm(stagePath);
  }

  async clearFinalizedSubmittedTransaction(
    finalizedInput: FinalizedSignalBatchEvidence | null,
  ): Promise<void> {
    if (finalizedInput === null) return;
    const finalizedArtifact = snapshotArtifact(finalizedInput.artifact);
    const finalizedTransactionHash = normalizedFelt(
      finalizedInput.transactionHash,
      "finalized transaction hash",
      { nonzero: true },
    );
    const sequence = finalizedArtifact.batch.sequence;
    const stage = await this.readStage(this.pathForSequence(sequence), sequence, undefined);
    if (stage === null) {
      try {
        await readFile(this.submittedPathForSequence(sequence), "utf8");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
        throw error;
      }
      throw new Error("Refusing to clear a submitted transaction without its immutable stage");
    }
    if (
      stage.artifactSha256 !== sha256Hex(finalizedArtifact) ||
      canonicalJson(stage.artifact) !== canonicalJson(finalizedArtifact)
    ) {
      throw new Error("Refusing to clear a submitted transaction for a different finalized batch");
    }
    const submitted = await this.loadSubmittedTransaction(stage);
    if (submitted === null) return;
    if (submitted.transactionHash !== finalizedTransactionHash) {
      throw new Error("Refusing to clear a different finalized transaction");
    }
    await this.clearSubmittedTransaction(stage, submitted.transactionHash);
  }

  async recordSubmittedTransaction(
    stage: StagedSignalBatchRecord,
    transactionHashInput: StarkFeltInput,
  ): Promise<SubmittedSignalBatchRecord> {
    this.assertStageIdentity(stage);
    const transactionHash = normalizedFelt(transactionHashInput, "submitted transaction hash", {
      nonzero: true,
    });
    const record: SubmittedSignalBatchRecord = {
      version: SUBMITTED_VERSION,
      helperAddress: this.helperAddress,
      sequence: stage.artifact.batch.sequence,
      artifactSha256: stage.artifactSha256,
      transactionHash,
    };
    const journalPath = this.submittedPathForSequence(record.sequence);
    const temporaryPath = path.join(
      this.stageDirectory,
      `.${record.sequence}.${process.pid}.${randomUUID()}.submitted.tmp`,
    );
    await mkdir(this.stageDirectory, { recursive: true });
    try {
      await writeFile(temporaryPath, canonicalJson(record), {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
      });
      try {
        await link(temporaryPath, journalPath);
        return record;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        const existing = await this.loadSubmittedTransaction(stage);
        if (existing?.transactionHash !== transactionHash) {
          throw new Error("Refusing to replace a different submitted signal batch transaction");
        }
        return existing;
      }
    } finally {
      await rm(temporaryPath, { force: true }).catch(() => undefined);
    }
  }

  async loadSubmittedTransaction(
    stage: StagedSignalBatchRecord,
  ): Promise<SubmittedSignalBatchRecord | null> {
    this.assertStageIdentity(stage);
    const journalPath = this.submittedPathForSequence(stage.artifact.batch.sequence);
    let raw: string;
    try {
      raw = await readFile(journalPath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
      throw error;
    }
    try {
      const value = JSON.parse(raw) as unknown;
      if (!exactObject(value, SUBMITTED_FIELDS) || canonicalJson(value) !== raw) {
        throw new Error("Malformed submitted signal batch transaction");
      }
      const candidate = value as unknown as SubmittedSignalBatchRecord;
      if (
        candidate.version !== SUBMITTED_VERSION ||
        candidate.helperAddress !== this.helperAddress ||
        candidate.sequence !== stage.artifact.batch.sequence ||
        candidate.artifactSha256 !== stage.artifactSha256 ||
        candidate.transactionHash !== normalizedFelt(
          candidate.transactionHash,
          "submitted transaction hash",
          { nonzero: true },
        )
      ) {
        throw new Error("Malformed submitted signal batch transaction");
      }
      return candidate;
    } catch (error) {
      if (
        error instanceof Error &&
        error.message === "Malformed submitted signal batch transaction"
      ) {
        throw error;
      }
      throw new Error("Malformed submitted signal batch transaction", { cause: error });
    }
  }

  async clearSubmittedTransaction(
    stage: StagedSignalBatchRecord,
    transactionHashInput: StarkFeltInput,
  ): Promise<void> {
    const existing = await this.loadSubmittedTransaction(stage);
    if (existing === null) return;
    const transactionHash = normalizedFelt(transactionHashInput, "submitted transaction hash", {
      nonzero: true,
    });
    if (existing.transactionHash !== transactionHash) {
      throw new Error("Refusing to clear a different submitted signal batch transaction");
    }
    await rm(this.submittedPathForSequence(existing.sequence));
  }

  private pathForSequence(sequence: number): string {
    if (!Number.isSafeInteger(sequence) || sequence < 0) {
      throw new Error("Invalid staged signal batch sequence");
    }
    return path.join(this.stageDirectory, `${sequence}.json`);
  }

  private submittedPathForSequence(sequence: number): string {
    if (!Number.isSafeInteger(sequence) || sequence < 0) {
      throw new Error("Invalid submitted signal batch sequence");
    }
    return path.join(this.stageDirectory, `${sequence}.submitted.json`);
  }

  private assertStageIdentity(stage: StagedSignalBatchRecord): void {
    if (
      stage.version !== STAGE_VERSION ||
      stage.helperAddress !== this.helperAddress ||
      stage.operatorAttestationPublicKey !== this.operatorPublicKey ||
      !isSignedSignalBatchArtifactStructure(stage.artifact) ||
      stage.artifactSha256 !== sha256Hex(stage.artifact) ||
      stage.artifactCid !== cidV1FromSha256Hex(stage.artifactSha256)
    ) {
      throw new Error("Submitted transaction does not match the immutable staged signal batch");
    }
  }

  private expectedNextSequence(
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): number {
    const sequence = previousFinalizedArtifact === null
      ? 0
      : previousFinalizedArtifact.batch.sequence + 1;
    if (!Number.isSafeInteger(sequence) || sequence < 0) {
      throw new Error("Invalid latest finalized signal batch sequence");
    }
    return sequence;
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
    stagePath: string,
    sequence: number,
    previousFinalizedArtifact: SignedSignalBatchArtifact | null | undefined,
  ): Promise<StagedSignalBatchRecord | null> {
    let raw: string;
    try {
      raw = await readFile(stagePath, "utf8");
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
        artifact.batch.sequence !== sequence ||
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
        this.validateArtifactLink(artifact, previousFinalizedArtifact);
      }
      return candidate;
    } catch (error) {
      if (
        error instanceof Error &&
        (
          error.message === "Staged signal batch does not follow latest finalized artifact" ||
          error.message === "Staged signal batch report frontier rewinds latest finalized artifact"
        )
      ) {
        throw error;
      }
      throw new Error("Malformed staged signal batch", { cause: error });
    }
  }

  private validateArtifactLink(
    artifact: SignedSignalBatchArtifact,
    previousFinalizedArtifact: SignedSignalBatchArtifact | null,
  ): void {
    const expectedSequence = this.expectedNextSequence(previousFinalizedArtifact);
    const expectedPrevious = previousFinalizedArtifact === null
      ? null
      : sha256Hex(previousFinalizedArtifact);
    if (
      artifact.batch.sequence !== expectedSequence ||
      artifact.batch.previousBatchSha256 !== expectedPrevious
    ) {
      throw new Error("Staged signal batch does not follow latest finalized artifact");
    }
    if (
      previousFinalizedArtifact !== null &&
      artifact.batch.reportCount < previousFinalizedArtifact.batch.reportCount
    ) {
      throw new Error("Staged signal batch report frontier rewinds latest finalized artifact");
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
  reportCount: number,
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
  if (!Number.isSafeInteger(reportCount) || reportCount < 0) {
    throw new Error("Invalid signal batch report frontier");
  }
  if (
    previousSignedArtifact !== null &&
    reportCount < previousSignedArtifact.batch.reportCount
  ) {
    throw new Error("Signal batch report frontier cannot decrease");
  }

  const sequence = previousSignedArtifact === null
    ? 0
    : previousSignedArtifact.batch.sequence + 1;
  if (!Number.isSafeInteger(sequence)) {
    throw new Error("Signal batch sequence overflow");
  }

  const minimumTips = minimumTipByOrganization(state);
  const reportSequences = new Map<number, DatabaseState["posts"][number]>();
  for (const post of state.posts.filter((candidate) => candidate.publicationStatus === "anchored")) {
    if (
      post.anchorReportSequence === undefined ||
      !Number.isSafeInteger(post.anchorReportSequence) ||
      post.anchorReportSequence < 0 ||
      reportSequences.has(post.anchorReportSequence)
    ) {
      throw new Error(`Invalid or duplicate anchored report sequence for post ${post.id}`);
    }
    reportSequences.set(post.anchorReportSequence, post);
  }
  for (let reportSequence = 0; reportSequence < reportCount; reportSequence += 1) {
    if (!reportSequences.has(reportSequence)) {
      throw new Error(`Missing anchored report sequence ${reportSequence} inside batch frontier`);
    }
  }
  const anchoredPosts = [...reportSequences.entries()]
    .filter(([reportSequence]) => reportSequence < reportCount)
    .map(([, post]) => post)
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
    reportCount,
    previousSignedArtifact,
    generatedAt,
    votes,
    tipAggregates,
  });
}

/** Largest contiguous repository-visible report prefix bounded by the helper count. */
export function reportFrontierForState(
  state: DatabaseState,
  publishedReportCount: number,
  minimumReportCount: number,
): number {
  if (
    !Number.isSafeInteger(publishedReportCount) ||
    publishedReportCount < 0 ||
    !Number.isSafeInteger(minimumReportCount) ||
    minimumReportCount < 0 ||
    minimumReportCount > publishedReportCount
  ) {
    throw new Error("Invalid report frontier bounds");
  }
  const sequences = new Set<number>();
  for (const post of state.posts.filter((candidate) => candidate.publicationStatus === "anchored")) {
    const sequence = post.anchorReportSequence;
    if (
      sequence === undefined ||
      !Number.isSafeInteger(sequence) ||
      sequence < 0 ||
      sequence >= publishedReportCount ||
      sequences.has(sequence)
    ) {
      throw new Error(`Invalid or duplicate anchored report sequence for post ${post.id}`);
    }
    sequences.add(sequence);
  }
  for (let sequence = 0; sequence < minimumReportCount; sequence += 1) {
    if (!sequences.has(sequence)) {
      throw new Error(`Previously finalized report sequence ${sequence} is missing`);
    }
  }
  let frontier = minimumReportCount;
  while (frontier < publishedReportCount && sequences.has(frontier)) frontier += 1;
  return frontier;
}
