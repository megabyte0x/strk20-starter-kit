import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  isSignedSignalBatchArtifactStructure,
  verifySignedBatchChain,
  type SignatureVerifier,
} from "@/domain/availability";
import { canonicalJson, sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "@/domain/cid";
import type { SignedSignalBatchArtifact } from "@/domain/types";
import type { FinalizedSignalReader } from "./ports";

type FeltInput = string | number | bigint;

export interface BatchAnchoredEventInput {
  emitter: FeltInput;
  sequence: FeltInput;
  reportCount: FeltInput;
  batchSha256High: FeltInput;
  batchSha256Low: FeltInput;
  previousBatchSha256High: FeltInput;
  previousBatchSha256Low: FeltInput;
}

export interface FinalizeSignalBatchInput {
  artifact: SignedSignalBatchArtifact;
  artifactSha256: string;
  artifactCid: string;
  transactionHash: FeltInput;
  event: BatchAnchoredEventInput;
}

export interface FinalizedBatchAnchoredEvent {
  emitter: string;
  sequence: string;
  reportCount: string;
  batchSha256High: string;
  batchSha256Low: string;
  previousBatchSha256High: string;
  previousBatchSha256Low: string;
}

export interface FinalizedSignalBatchRecord {
  artifact: SignedSignalBatchArtifact;
  artifactSha256: string;
  artifactCid: string;
  transactionHash: string;
  helperAddress: string;
  event: FinalizedBatchAnchoredEvent;
}

export interface BatchReceiptExpectation {
  helperAddress: FeltInput;
  expectedTransactionHash: FeltInput;
  artifact: SignedSignalBatchArtifact;
  artifactSha256: string;
}

export interface MatchedBatchAnchoredReceipt {
  transactionHash: string;
  event: BatchAnchoredEventInput;
}

export interface FinalizeAcceptedSignalBatchInput extends BatchReceiptExpectation {
  artifactCid: string;
  receipt: unknown;
}

interface FinalizedSignalLedger {
  version: "canary-finalized-signal-ledger-v1";
  entries: FinalizedSignalBatchRecord[];
}

const LEDGER_VERSION = "canary-finalized-signal-ledger-v1" as const;
const SHA256_DIGEST = /^0x[0-9a-f]{64}$/;
const HEX_FELT = /^0[xX][0-9a-fA-F]+$/;
const STARK_FIELD_PRIME = BigInt(
  "0x800000000000011000000000000000000000000000000000000000000000001",
);
const U128_MAX = (1n << 128n) - 1n;
const U64_MAX = (1n << 64n) - 1n;
const ROOT_FIELDS = ["version", "entries"] as const;
const RECORD_FIELDS = [
  "artifact",
  "artifactSha256",
  "artifactCid",
  "transactionHash",
  "helperAddress",
  "event",
] as const;
const EVENT_FIELDS = [
  "emitter",
  "sequence",
  "reportCount",
  "batchSha256High",
  "batchSha256Low",
  "previousBatchSha256High",
  "previousBatchSha256Low",
] as const;
const PROCESS_LEDGER_QUEUES = new Map<string, Promise<void>>();

function exactObject(
  value: unknown,
  fields: readonly string[],
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const allowed = new Set(fields);
  const keys = Reflect.ownKeys(value);
  return (
    keys.length === fields.length &&
    keys.every(
      (key) =>
        typeof key === "string" &&
        allowed.has(key) &&
        Object.prototype.propertyIsEnumerable.call(value, key),
    )
  );
}

function feltBigInt(value: FeltInput, label: string): bigint {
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
  if (numeric < 0n || numeric >= STARK_FIELD_PRIME) {
    throw new Error(`Invalid ${label}`);
  }
  return numeric;
}

function normalizeFelt(
  value: FeltInput,
  label: string,
  maximum: bigint = STARK_FIELD_PRIME - 1n,
): string {
  const numeric = feltBigInt(value, label);
  if (numeric > maximum) throw new Error(`Invalid ${label}`);
  return `0x${numeric.toString(16)}`;
}

function normalizeNonzeroFelt(value: FeltInput, label: string): string {
  const normalized = normalizeFelt(value, label);
  if (normalized === "0x0") throw new Error(`Invalid ${label}`);
  return normalized;
}

function normalizeEvent(event: BatchAnchoredEventInput): FinalizedBatchAnchoredEvent {
  return {
    emitter: normalizeNonzeroFelt(event.emitter, "event emitter"),
    sequence: normalizeFelt(event.sequence, "event sequence", U64_MAX),
    reportCount: normalizeFelt(event.reportCount, "event report frontier", U64_MAX),
    batchSha256High: normalizeFelt(event.batchSha256High, "event digest", U128_MAX),
    batchSha256Low: normalizeFelt(event.batchSha256Low, "event digest", U128_MAX),
    previousBatchSha256High: normalizeFelt(
      event.previousBatchSha256High,
      "event previous digest",
      U128_MAX,
    ),
    previousBatchSha256Low: normalizeFelt(
      event.previousBatchSha256Low,
      "event previous digest",
      U128_MAX,
    ),
  };
}

function normalizedDigestPair(digest: string): readonly [string, string] {
  const [high, low] = feltPairFromSha256Hex(digest);
  return [
    normalizeFelt(high, "artifact digest", U128_MAX),
    normalizeFelt(low, "artifact digest", U128_MAX),
  ];
}

function emptyLedger(): FinalizedSignalLedger {
  return { version: LEDGER_VERSION, entries: [] };
}

function malformedLedger(): Error {
  return new Error("Malformed finalized batch ledger");
}

function invalidAcceptedReceipt(): Error {
  return new Error("Receipt is not an accepted matching BatchAnchored receipt");
}

function rpcRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function matchingReceiptFelt(
  value: unknown,
  expected: string,
  label: string,
  maximum: bigint = STARK_FIELD_PRIME - 1n,
): boolean {
  try {
    return normalizeFelt(value as FeltInput, label, maximum) === expected;
  } catch {
    return false;
  }
}

const BATCH_ANCHORED_SELECTOR =
  "0x22bdc51ddf143e4381e33dac6756446090c746a801c5db7f663aaeef2e885f1";

/**
 * Match the exact accepted helper event that authorizes finalization.
 * Receipt objects remain `unknown` so malformed RPC payloads fail closed.
 */
export function matchAcceptedBatchAnchoredReceipt(
  receiptInput: unknown,
  expected: BatchReceiptExpectation,
): MatchedBatchAnchoredReceipt {
  try {
    const receipt = rpcRecord(receiptInput);
    if (
      receipt === null ||
      receipt.execution_status !== "SUCCEEDED" ||
      (receipt.finality_status !== "ACCEPTED_ON_L1" &&
        receipt.finality_status !== "ACCEPTED_ON_L2") ||
      !Array.isArray(receipt.events) ||
      !validSignedArtifact(expected.artifact)
    ) {
      throw invalidAcceptedReceipt();
    }

    const helperAddress = normalizeNonzeroFelt(expected.helperAddress, "helper address");
    const transactionHash = normalizeNonzeroFelt(
      receipt.transaction_hash as FeltInput,
      "transaction hash",
    );
    const expectedTransactionHash = normalizeNonzeroFelt(
      expected.expectedTransactionHash,
      "expected transaction hash",
    );
    if (transactionHash !== expectedTransactionHash) {
      throw invalidAcceptedReceipt();
    }
    const artifactSha256 = sha256Hex(expected.artifact);
    if (expected.artifactSha256 !== artifactSha256) {
      throw invalidAcceptedReceipt();
    }
    const [batchHigh, batchLow] = normalizedDigestPair(artifactSha256);
    const [previousHigh, previousLow] = expected.artifact.batch.previousBatchSha256
      ? normalizedDigestPair(expected.artifact.batch.previousBatchSha256)
      : (["0x0", "0x0"] as const);
    const sequence = `0x${expected.artifact.batch.sequence.toString(16)}`;
    const reportCount = `0x${expected.artifact.batch.reportCount.toString(16)}`;

    const matches: BatchAnchoredEventInput[] = [];
    for (const eventInput of receipt.events) {
      const event = rpcRecord(eventInput);
      if (
        event === null ||
        !Array.isArray(event.keys) ||
        !Array.isArray(event.data) ||
        event.keys.length !== 2 ||
        event.data.length !== 5
      ) {
        continue;
      }
      if (
        !matchingReceiptFelt(event.from_address, helperAddress, "event emitter") ||
        !matchingReceiptFelt(event.keys[0], BATCH_ANCHORED_SELECTOR, "event selector") ||
        !matchingReceiptFelt(event.keys[1], sequence, "event sequence", U64_MAX) ||
        !matchingReceiptFelt(event.data[0], reportCount, "event report frontier", U64_MAX) ||
        !matchingReceiptFelt(event.data[1], batchHigh, "event digest", U128_MAX) ||
        !matchingReceiptFelt(event.data[2], batchLow, "event digest", U128_MAX) ||
        !matchingReceiptFelt(event.data[3], previousHigh, "event previous digest", U128_MAX) ||
        !matchingReceiptFelt(event.data[4], previousLow, "event previous digest", U128_MAX)
      ) {
        continue;
      }
      matches.push({
        emitter: event.from_address as FeltInput,
        sequence: event.keys[1] as FeltInput,
        reportCount: event.data[0] as FeltInput,
        batchSha256High: event.data[1] as FeltInput,
        batchSha256Low: event.data[2] as FeltInput,
        previousBatchSha256High: event.data[3] as FeltInput,
        previousBatchSha256Low: event.data[4] as FeltInput,
      });
    }

    if (matches.length !== 1) throw invalidAcceptedReceipt();
    return { transactionHash, event: matches[0] };
  } catch (error) {
    if (error instanceof Error && error.message === invalidAcceptedReceipt().message) {
      throw error;
    }
    throw invalidAcceptedReceipt();
  }
}

/** Finalize only after the pure matcher proves accepted on-chain evidence. */
export async function finalizeAcceptedSignalBatch(
  store: Pick<FileFinalizedBatchStore, "finalize">,
  input: FinalizeAcceptedSignalBatchInput,
): Promise<string> {
  const matched = matchAcceptedBatchAnchoredReceipt(input.receipt, input);
  await store.finalize({
    artifact: input.artifact,
    artifactSha256: input.artifactSha256,
    artifactCid: input.artifactCid,
    transactionHash: matched.transactionHash,
    event: matched.event,
  });
  return matched.transactionHash;
}

function validSignedArtifact(value: unknown): value is SignedSignalBatchArtifact {
  if (!isSignedSignalBatchArtifactStructure(value)) return false;
  const voters = new Set<string>();
  for (const vote of value.batch.votes) {
    let walletIdentity: string;
    try {
      walletIdentity = BigInt(vote.walletAddress).toString(16);
    } catch {
      return false;
    }
    const identity = `${vote.postId}\u0000${walletIdentity}`;
    if (voters.has(identity)) return false;
    voters.add(identity);
  }
  const tipPosts = new Set<string>();
  for (const aggregate of value.batch.tipAggregates) {
    if (tipPosts.has(aggregate.postId)) return false;
    tipPosts.add(aggregate.postId);
  }
  return true;
}

function snapshotSignedArtifact(value: unknown): SignedSignalBatchArtifact {
  if (!validSignedArtifact(value)) {
    throw new Error("Invalid signed signal batch artifact");
  }
  const snapshot = JSON.parse(canonicalJson(value)) as unknown;
  if (!validSignedArtifact(snapshot)) {
    throw new Error("Invalid signed signal batch artifact");
  }
  return snapshot;
}

function verifiesSignedChain(
  artifacts: readonly SignedSignalBatchArtifact[],
  operatorPublicKey: string,
  signatureVerifier: SignatureVerifier | undefined,
): boolean {
  return signatureVerifier === undefined
    ? verifySignedBatchChain(artifacts, operatorPublicKey)
    : verifySignedBatchChain(artifacts, operatorPublicKey, signatureVerifier);
}

function serializedLedgerOperation<T>(
  ledgerPath: string,
  operation: () => Promise<T>,
): Promise<T> {
  const key = path.normalize(path.resolve(ledgerPath));
  const predecessor = PROCESS_LEDGER_QUEUES.get(key) ?? Promise.resolve();
  const run = predecessor.then(operation);
  const tail = run.then(
    () => undefined,
    () => undefined,
  );
  PROCESS_LEDGER_QUEUES.set(key, tail);
  return run.finally(() => {
    if (PROCESS_LEDGER_QUEUES.get(key) === tail) {
      PROCESS_LEDGER_QUEUES.delete(key);
    }
  });
}

function expectedPreviousDigest(
  previous: FinalizedSignalBatchRecord | undefined,
): string | null {
  return previous?.artifactSha256 ?? null;
}

function verifyRecord(
  value: unknown,
  sequence: number,
  previous: FinalizedSignalBatchRecord | undefined,
  configuredHelperAddress: string,
): FinalizedSignalBatchRecord {
  try {
    if (!exactObject(value, RECORD_FIELDS)) throw malformedLedger();
    const candidate = value as unknown as FinalizedSignalBatchRecord;
    if (!validSignedArtifact(candidate.artifact)) throw malformedLedger();
    if (
      candidate.artifact.batch.sequence !== sequence ||
      candidate.artifact.batch.previousBatchSha256 !== expectedPreviousDigest(previous)
    ) {
      throw malformedLedger();
    }

    const digest = sha256Hex(candidate.artifact);
    if (
      !SHA256_DIGEST.test(candidate.artifactSha256) ||
      candidate.artifactSha256 !== digest ||
      candidate.artifactCid !== cidV1FromSha256Hex(digest)
    ) {
      throw malformedLedger();
    }
    if (
      candidate.transactionHash !==
        normalizeNonzeroFelt(candidate.transactionHash, "transaction hash") ||
      candidate.helperAddress !==
        normalizeNonzeroFelt(candidate.helperAddress, "helper address") ||
      candidate.helperAddress !== configuredHelperAddress ||
      !exactObject(candidate.event, EVENT_FIELDS)
    ) {
      throw malformedLedger();
    }
    const normalizedEvent = normalizeEvent(candidate.event);
    if (canonicalJson(normalizedEvent) !== canonicalJson(candidate.event)) {
      throw malformedLedger();
    }

    const [expectedHigh, expectedLow] = normalizedDigestPair(digest);
    const [expectedPreviousHigh, expectedPreviousLow] = previous
      ? normalizedDigestPair(previous.artifactSha256)
      : (["0x0", "0x0"] as const);
    if (
      normalizedEvent.emitter !== candidate.helperAddress ||
      normalizedEvent.sequence !== `0x${sequence.toString(16)}` ||
      normalizedEvent.reportCount !== `0x${candidate.artifact.batch.reportCount.toString(16)}` ||
      normalizedEvent.batchSha256High !== expectedHigh ||
      normalizedEvent.batchSha256Low !== expectedLow ||
      normalizedEvent.previousBatchSha256High !== expectedPreviousHigh ||
      normalizedEvent.previousBatchSha256Low !== expectedPreviousLow
    ) {
      throw malformedLedger();
    }
    return candidate;
  } catch (error) {
    if (error instanceof Error && error.message === "Malformed finalized batch ledger") {
      throw error;
    }
    throw malformedLedger();
  }
}

function parseLedger(
  raw: string,
  configuredHelperAddress: string,
  operatorPublicKey: string,
  signatureVerifier: SignatureVerifier | undefined,
): FinalizedSignalLedger {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw malformedLedger();
  }
  if (
    !exactObject(value, ROOT_FIELDS) ||
    value.version !== LEDGER_VERSION ||
    !Array.isArray(value.entries)
  ) {
    throw malformedLedger();
  }

  const entries: FinalizedSignalBatchRecord[] = [];
  for (let index = 0; index < value.entries.length; index += 1) {
    entries.push(
      verifyRecord(value.entries[index], index, entries[index - 1], configuredHelperAddress),
    );
  }
  if (
    !verifiesSignedChain(
      entries.map((entry) => entry.artifact),
      operatorPublicKey,
      signatureVerifier,
    )
  ) {
    throw malformedLedger();
  }
  return { version: LEDGER_VERSION, entries };
}

function makeRecord(
  input: FinalizeSignalBatchInput,
  helperAddress: string,
): FinalizedSignalBatchRecord {
  const artifact = snapshotSignedArtifact(input.artifact);
  const artifactSha256 = sha256Hex(artifact);
  if (!SHA256_DIGEST.test(input.artifactSha256) || input.artifactSha256 !== artifactSha256) {
    throw new Error("Artifact SHA mismatch");
  }
  const artifactCid = cidV1FromSha256Hex(artifactSha256);
  if (input.artifactCid !== artifactCid) {
    throw new Error("Artifact CID mismatch");
  }

  const transactionHash = normalizeNonzeroFelt(input.transactionHash, "transaction hash");
  const event = normalizeEvent(input.event);
  if (event.emitter !== helperAddress) {
    throw new Error("Event emitter mismatch");
  }
  if (event.sequence !== `0x${artifact.batch.sequence.toString(16)}`) {
    throw new Error("Event sequence mismatch");
  }
  if (event.reportCount !== `0x${artifact.batch.reportCount.toString(16)}`) {
    throw new Error("Event report frontier mismatch");
  }

  const [expectedHigh, expectedLow] = normalizedDigestPair(artifactSha256);
  if (
    event.batchSha256High !== expectedHigh ||
    event.batchSha256Low !== expectedLow
  ) {
    throw new Error("Event digest mismatch");
  }
  const [expectedPreviousHigh, expectedPreviousLow] = artifact.batch.previousBatchSha256
    ? normalizedDigestPair(artifact.batch.previousBatchSha256)
    : (["0x0", "0x0"] as const);
  if (
    event.previousBatchSha256High !== expectedPreviousHigh ||
    event.previousBatchSha256Low !== expectedPreviousLow
  ) {
    throw new Error("Event previous digest mismatch");
  }

  return {
    artifact,
    artifactSha256,
    artifactCid,
    transactionHash,
    helperAddress,
    event,
  };
}

export class FileFinalizedBatchStore implements FinalizedSignalReader {
  private readonly ledgerPath: string;
  private readonly helperAddress: string;
  private readonly operatorPublicKey: string;

  constructor(
    dataDirectory: string,
    helperAddress: FeltInput,
    operatorAttestationPublicKey: FeltInput,
    private readonly signatureVerifier?: SignatureVerifier,
  ) {
    this.ledgerPath = path.join(
      path.normalize(path.resolve(dataDirectory)),
      "batches",
      "finalized.json",
    );
    this.helperAddress = normalizeNonzeroFelt(helperAddress, "helper address");
    this.operatorPublicKey = normalizeNonzeroFelt(
      operatorAttestationPublicKey,
      "operator attestation public key",
    );
  }

  latest(): Promise<SignedSignalBatchArtifact | null> {
    return this.latestRecord().then((record) => record?.artifact ?? null);
  }

  latestRecord(): Promise<FinalizedSignalBatchRecord | null> {
    return this.serialized(async () => {
      const ledger = await this.readLedger();
      return ledger.entries.at(-1) ?? null;
    });
  }

  finalize(input: FinalizeSignalBatchInput): Promise<void> {
    let record: FinalizedSignalBatchRecord;
    try {
      record = makeRecord(input, this.helperAddress);
    } catch (error) {
      return Promise.reject(error);
    }
    return this.serialized(async () => {
      const ledger = await this.readLedger();
      const sequence = record.artifact.batch.sequence;

      if (sequence < ledger.entries.length) {
        const existing = ledger.entries[sequence];
        if (canonicalJson(existing) === canonicalJson(record)) return;
        throw new Error(`Conflicting finalized batch sequence ${sequence}`);
      }
      if (sequence > ledger.entries.length) {
        throw new Error(`Finalized batch sequence gap at ${sequence}`);
      }

      const previous = ledger.entries.at(-1);
      if (
        record.artifact.batch.previousBatchSha256 !== expectedPreviousDigest(previous)
      ) {
        throw new Error(`Signed-artifact linkage gap at sequence ${sequence}`);
      }
      const candidateChain = [
        ...ledger.entries.map((entry) => entry.artifact),
        record.artifact,
      ];
      if (
        !verifiesSignedChain(
          candidateChain,
          this.operatorPublicKey,
          this.signatureVerifier,
        )
      ) {
        throw new Error("Invalid signal batch attestation chain");
      }
      ledger.entries.push(record);
      await this.writeLedger(ledger);
    });
  }

  private serialized<T>(operation: () => Promise<T>): Promise<T> {
    return serializedLedgerOperation(this.ledgerPath, operation);
  }

  private async readLedger(): Promise<FinalizedSignalLedger> {
    let raw: string;
    try {
      raw = await readFile(this.ledgerPath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return emptyLedger();
      throw error;
    }
    return parseLedger(
      raw,
      this.helperAddress,
      this.operatorPublicKey,
      this.signatureVerifier,
    );
  }

  private async writeLedger(ledger: FinalizedSignalLedger): Promise<void> {
    const temporaryPath = `${this.ledgerPath}.${process.pid}.${randomUUID()}.tmp`;
    await mkdir(path.dirname(this.ledgerPath), { recursive: true });
    try {
      await writeFile(temporaryPath, `${JSON.stringify(ledger, null, 2)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
      await rename(temporaryPath, this.ledgerPath);
    } catch (error) {
      await rm(temporaryPath, { force: true }).catch(() => undefined);
      throw error;
    }
  }
}

/**
 * Defers the helper key lookup until a canonical feed read, then delegates to
 * the same fail-closed file reader used by the operator finalization path.
 */
export class LazyVerifiedFinalizedSignalReader implements FinalizedSignalReader {
  private storePromise?: Promise<FileFinalizedBatchStore>;

  constructor(
    private readonly dataDirectory: string,
    private readonly helperAddress: FeltInput,
    private readonly readOperatorAttestationPublicKey: () => Promise<FeltInput>,
  ) {}

  async latest(): Promise<SignedSignalBatchArtifact | null> {
    const initialization = this.storePromise ?? this.readOperatorAttestationPublicKey().then(
      (publicKey) => new FileFinalizedBatchStore(
        this.dataDirectory,
        this.helperAddress,
        publicKey,
      ),
    );
    this.storePromise = initialization;
    let store: FileFinalizedBatchStore;
    try {
      store = await initialization;
    } catch (error) {
      if (this.storePromise === initialization) this.storePromise = undefined;
      throw error;
    }
    return store.latest();
  }
}
