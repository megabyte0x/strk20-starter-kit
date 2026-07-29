import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  Account,
  RpcProvider,
  TransactionFinalityStatus,
  hash,
  num,
  type Call,
} from "starknet";
import { sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type { DatabaseState, SignedSignalBatchArtifact } from "@/domain/types";
import { selectContentStore } from "@/server/container";
import {
  FileFinalizedBatchStore,
  finalizeAcceptedSignalBatch,
  matchAcceptedBatchAnchoredReceipt,
} from "@/server/finalized-batches";
import {
  FileSignalBatchStageStore,
  assertOperatorAttestationPublicKey,
  assembleSignalBatch,
  buildSignalBatchAnchorCall,
  decideSignalBatchSequence,
  normalizeNonzeroStarkFieldElement,
  normalizeStarkCurvePrivateKey,
  reportFrontierForState,
  signSignalBatch,
  type StagedSignalBatchRecord,
  type SubmittedSignalBatchRecord,
} from "@/server/signal-batches";

interface AnchorBatchEnvironment {
  [name: string]: string | undefined;
  CANARY_DATA_DIR?: string;
  CANARY_SERVER_RPC_URL?: string;
  CANARY_PUBLICATION_HELPER_ADDRESS?: string;
  CANARY_OPERATOR_ACCOUNT_ADDRESS?: string;
  CANARY_OPERATOR_ACCOUNT_PRIVATE_KEY?: string;
  CANARY_OPERATOR_ATTESTATION_PRIVATE_KEY?: string;
  CANARY_IPFS_API_URL?: string;
}

interface ReceiptWrapper {
  value?: unknown;
}

interface RecoveryEventSource {
  getEvents(filter: Parameters<RpcProvider["getEvents"]>[0]): Promise<unknown>;
  getTransactionReceipt(transactionHash: string): Promise<unknown>;
}

const MAX_RECOVERY_EVENT_PAGES = 10_000;

function required(environment: AnchorBatchEnvironment, name: keyof AnchorBatchEnvironment): string {
  const value = environment[name]?.trim();
  if (!value) throw new Error(`${name} is required`);
  return value;
}

function rpcUrl(value: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("CANARY_SERVER_RPC_URL must be an HTTP(S) URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("CANARY_SERVER_RPC_URL must be an HTTP(S) URL");
  }
  return parsed.toString();
}

function unwrapReceipt(receipt: unknown): unknown {
  if (receipt !== null && typeof receipt === "object" && "value" in receipt) {
    return (receipt as ReceiptWrapper).value ?? receipt;
  }
  return receipt;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function databaseState(value: unknown): DatabaseState {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value)
  ) {
    throw new Error("Malformed Canary repository state");
  }
  const candidate = value as Record<string, unknown>;
  if (
    candidate.schemaVersion !== 1 ||
    !Array.isArray(candidate.organizations) ||
    !Array.isArray(candidate.reports) ||
    !Array.isArray(candidate.posts) ||
    !Array.isArray(candidate.votes) ||
    !Array.isArray(candidate.tips) ||
    !Array.isArray(candidate.challenges) ||
    !Array.isArray(candidate.payouts)
  ) {
    throw new Error("Malformed Canary repository state");
  }
  return candidate as unknown as DatabaseState;
}

async function readExistingRepository(dataDirectory: string): Promise<DatabaseState> {
  const repositoryPath = path.join(dataDirectory, "canary.json");
  let raw: string;
  try {
    raw = await readFile(repositoryPath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(`Canary repository does not exist at ${repositoryPath}`);
    }
    throw error;
  }
  try {
    return databaseState(JSON.parse(raw) as unknown);
  } catch (error) {
    if (error instanceof Error && error.message === "Malformed Canary repository state") {
      throw error;
    }
    throw new Error("Malformed Canary repository state", { cause: error });
  }
}

async function helperView(
  provider: RpcProvider,
  helperAddress: string,
  entrypoint:
    | "get_operator_attestation_public_key"
    | "get_next_batch_sequence"
    | "get_published_report_count",
): Promise<string> {
  const result = await provider.callContract({
    contractAddress: helperAddress,
    entrypoint,
    calldata: [],
  });
  if (result.length !== 1 || typeof result[0] !== "string") {
    throw new Error(`Malformed ${entrypoint} helper response`);
  }
  return result[0];
}

export function normalizeHelperReportCount(value: unknown): number {
  if (typeof value !== "string" || !/^0x(?:0|[1-9a-f][0-9a-f]*)$/.test(value)) {
    throw new Error("Malformed get_published_report_count helper response");
  }
  const count = BigInt(value);
  if (count > (1n << 64n) - 1n || count > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Helper publication count exceeds the supported safe integer range");
  }
  return Number(count);
}

async function prepareStage(input: {
  dataDirectory: string;
  stageStore: FileSignalBatchStageStore;
  helperAddress: string;
  operatorPublicKey: string;
  operatorPrivateKey: string;
  previous: SignedSignalBatchArtifact | null;
  publishedReportCount: number;
  ipfsApiUrl?: string;
  now: () => Date;
}): Promise<{
  stageStore: FileSignalBatchStageStore;
  stage: StagedSignalBatchRecord;
}> {
  const stageStore = input.stageStore;
  const contentStore = selectContentStore({
    dataDirectory: input.dataDirectory,
    ipfsApiUrl: input.ipfsApiUrl,
  });
  const existing = await stageStore.load(input.previous);
  if (existing !== null) {
    if (existing.artifact.batch.reportCount > input.publishedReportCount) {
      throw new Error("Staged report frontier exceeds the helper publication count");
    }
    const stored = await contentStore.putPublicArtifact(existing.artifact);
    if (stored.cid !== existing.artifactCid) {
      throw new Error("Staged signal batch content CID mismatch");
    }
    return { stageStore, stage: existing };
  }

  const state = await readExistingRepository(input.dataDirectory);
  const reportCount = reportFrontierForState(
    state,
    input.publishedReportCount,
    input.previous?.batch.reportCount ?? 0,
  );
  const batch = assembleSignalBatch(
    state,
    input.previous,
    input.now().toISOString(),
    reportCount,
  );
  const artifact = signSignalBatch(batch, input.operatorPrivateKey);
  const artifactSha256 = sha256Hex(artifact);
  const expectedCid = cidV1FromSha256Hex(artifactSha256);
  const stored = await contentStore.putPublicArtifact(artifact);
  if (stored.cid !== expectedCid) {
    throw new Error("Signed signal batch content CID mismatch");
  }
  const stage = await stageStore.stage(artifact, expectedCid, input.previous);
  return { stageStore, stage };
}

export async function findRecoveryReceipt(
  provider: RecoveryEventSource,
  stage: StagedSignalBatchRecord,
  options: { maxPages?: number } = {},
): Promise<{ receipt: unknown; transactionHash: string }> {
  const selector = num.toHex(hash.getSelectorFromName("BatchAnchored"));
  const sequence = num.toHex(stage.artifact.batch.sequence);
  const transactionHashes = new Set<string>();
  const continuationTokens = new Set<string>();
  let continuationToken: string | undefined;
  const maxPages = options.maxPages ?? MAX_RECOVERY_EVENT_PAGES;
  if (!Number.isSafeInteger(maxPages) || maxPages <= 0) {
    throw new Error("Invalid recovery event page limit");
  }

  for (let pageNumber = 0; ; pageNumber += 1) {
    if (pageNumber >= maxPages) throw new Error("RECOVERY_EVENT_PAGE_LIMIT_EXCEEDED");
    const pageValue = await provider.getEvents({
      from_block: { block_number: 0 },
      to_block: "latest",
      address: stage.helperAddress,
      keys: [[selector], [sequence]],
      chunk_size: 100,
      ...(continuationToken === undefined
        ? {}
        : { continuation_token: continuationToken }),
    });
    const page = record(pageValue);
    if (!page || !Array.isArray(page.events)) {
      throw new Error("MALFORMED_RECOVERY_EVENT_PAGE");
    }
    for (const eventValue of page.events) {
      const event = record(eventValue);
      if (!event || typeof event.transaction_hash !== "string") {
        throw new Error("MALFORMED_RECOVERY_EVENT");
      }
      transactionHashes.add(
        normalizeNonzeroStarkFieldElement(event.transaction_hash, "recovery transaction hash"),
      );
    }
    const next = page.continuation_token;
    if (next === undefined) break;
    if (typeof next !== "string" || next.length === 0) {
      throw new Error("MALFORMED_RECOVERY_CONTINUATION_TOKEN");
    }
    if (continuationTokens.has(next)) {
      throw new Error("RECOVERY_CONTINUATION_TOKEN_CYCLE");
    }
    continuationTokens.add(next);
    continuationToken = next;
  }

  if (transactionHashes.size !== 1) {
    throw new Error(
      `Signal batch reconciliation required: expected one accepted transaction for sequence ${stage.artifact.batch.sequence}`,
    );
  }
  const [transactionHash] = transactionHashes;
  const receipt = unwrapReceipt(await provider.getTransactionReceipt(transactionHash));
  try {
    matchAcceptedBatchAnchoredReceipt(receipt, {
      helperAddress: stage.helperAddress,
      expectedTransactionHash: transactionHash,
      artifact: stage.artifact,
      artifactSha256: stage.artifactSha256,
    });
  } catch (error) {
    throw new Error("Signal batch reconciliation required: accepted event digest mismatch", {
      cause: error,
    });
  }
  return { receipt, transactionHash };
}

export async function reconcileSubmittedTransaction(
  provider: Pick<RecoveryEventSource, "getTransactionReceipt">,
  stage: StagedSignalBatchRecord,
  submitted: SubmittedSignalBatchRecord,
): Promise<
  | { status: "accepted"; receipt: unknown; transactionHash: string }
  | { status: "retryable"; reason: string }
> {
  const transactionHash = normalizeNonzeroStarkFieldElement(
    submitted.transactionHash,
    "submitted transaction hash",
  );
  if (
    submitted.version !== "canary-submitted-signal-batch-v1" ||
    submitted.helperAddress !== stage.helperAddress ||
    submitted.sequence !== stage.artifact.batch.sequence ||
    submitted.artifactSha256 !== stage.artifactSha256 ||
    transactionHash !== submitted.transactionHash
  ) {
    throw new Error("Submitted signal batch journal does not match the immutable stage");
  }

  let receipt: unknown;
  try {
    receipt = unwrapReceipt(await provider.getTransactionReceipt(transactionHash));
  } catch (error) {
    throw new Error("Submitted signal batch transaction is pending or ambiguous", {
      cause: error,
    });
  }
  const candidate = record(receipt);
  const receiptHash = candidate?.transaction_hash;
  let hashMatches = false;
  try {
    hashMatches = typeof receiptHash === "string" &&
      normalizeNonzeroStarkFieldElement(receiptHash, "receipt transaction hash") ===
        transactionHash;
  } catch {
    hashMatches = false;
  }
  const finality = typeof candidate?.finality_status === "string"
    ? candidate.finality_status
    : undefined;
  const execution = typeof candidate?.execution_status === "string"
    ? candidate.execution_status
    : undefined;
  if (
    hashMatches &&
    (finality === "ACCEPTED_ON_L1" || finality === "ACCEPTED_ON_L2") &&
    execution === "REVERTED"
  ) {
    return {
      status: "retryable",
      reason: "TRANSACTION_REVERTED",
    };
  }

  try {
    matchAcceptedBatchAnchoredReceipt(receipt, {
      helperAddress: stage.helperAddress,
      expectedTransactionHash: transactionHash,
      artifact: stage.artifact,
      artifactSha256: stage.artifactSha256,
    });
    return { status: "accepted", receipt, transactionHash };
  } catch (error) {
    throw new Error("Submitted signal batch transaction is pending or ambiguous", {
      cause: error,
    });
  }
}

export async function anchorSignalBatch(
  environment: AnchorBatchEnvironment = process.env,
  now: () => Date = () => new Date(),
): Promise<string> {
  const dataDirectory = path.normalize(path.resolve(required(environment, "CANARY_DATA_DIR")));
  const nodeUrl = rpcUrl(required(environment, "CANARY_SERVER_RPC_URL"));
  const helperAddress = normalizeNonzeroStarkFieldElement(
    required(environment, "CANARY_PUBLICATION_HELPER_ADDRESS"),
    "CANARY_PUBLICATION_HELPER_ADDRESS",
  );
  const operatorAccountAddress = normalizeNonzeroStarkFieldElement(
    required(environment, "CANARY_OPERATOR_ACCOUNT_ADDRESS"),
    "CANARY_OPERATOR_ACCOUNT_ADDRESS",
  );
  const operatorAccountPrivateKey = normalizeStarkCurvePrivateKey(
    required(environment, "CANARY_OPERATOR_ACCOUNT_PRIVATE_KEY"),
    "CANARY_OPERATOR_ACCOUNT_PRIVATE_KEY",
  );
  const operatorAttestationPrivateKey = normalizeStarkCurvePrivateKey(
    required(environment, "CANARY_OPERATOR_ATTESTATION_PRIVATE_KEY"),
    "CANARY_OPERATOR_ATTESTATION_PRIVATE_KEY",
  );
  const provider = new RpcProvider({ nodeUrl });

  const helperPublicKey = await helperView(
    provider,
    helperAddress,
    "get_operator_attestation_public_key",
  );
  const operatorPublicKey = assertOperatorAttestationPublicKey(
    operatorAttestationPrivateKey,
    helperPublicKey,
  );
  const publishedReportCountValue = await helperView(
    provider,
    helperAddress,
    "get_published_report_count",
  );
  const publishedReportCount = normalizeHelperReportCount(publishedReportCountValue);
  const finalizedStore = new FileFinalizedBatchStore(
    dataDirectory,
    helperAddress,
    operatorPublicKey,
  );
  const previousRecord = await finalizedStore.latestRecord();
  const previous = previousRecord?.artifact ?? null;
  const stageStore = new FileSignalBatchStageStore(
    dataDirectory,
    helperAddress,
    operatorPublicKey,
  );
  await stageStore.clearFinalizedSubmittedTransaction(previousRecord);
  const { stage } = await prepareStage({
    dataDirectory,
    stageStore,
    helperAddress,
    operatorPublicKey,
    operatorPrivateKey: operatorAttestationPrivateKey,
    previous,
    publishedReportCount,
    ipfsApiUrl: environment.CANARY_IPFS_API_URL,
    now,
  });

  let receipt: unknown;
  let expectedTransactionHash: string;
  const submittedJournal = await stageStore.loadSubmittedTransaction(stage);
  if (submittedJournal) {
    const resolution = await reconcileSubmittedTransaction(provider, stage, submittedJournal);
    if (resolution.status === "retryable") {
      await stageStore.clearSubmittedTransaction(stage, submittedJournal.transactionHash);
      throw new Error(
        `Submitted signal batch transaction definitively failed (${resolution.reason}); rerun to submit the exact stage again`,
      );
    }
    receipt = resolution.receipt;
    expectedTransactionHash = resolution.transactionHash;
  } else {
    const helperNextSequence = await helperView(
      provider,
      helperAddress,
      "get_next_batch_sequence",
    );
    const decision = decideSignalBatchSequence(
      helperNextSequence,
      stage.artifact.batch.sequence,
    );
    if (decision === "submit") {
      const account = new Account({
        provider,
        address: operatorAccountAddress,
        signer: operatorAccountPrivateKey,
      });
      const descriptor = buildSignalBatchAnchorCall(
        helperAddress,
        stage.artifact.batch.sequence,
        stage.artifact.batch.reportCount,
        stage.artifactSha256,
      );
      const call: Call = {
        ...descriptor,
        calldata: [...descriptor.calldata],
      };
      const submitted = await account.execute(call);
      const journal = await stageStore.recordSubmittedTransaction(
        stage,
        submitted.transaction_hash,
      );
      expectedTransactionHash = journal.transactionHash;
      receipt = unwrapReceipt(
        await provider.waitForTransaction(journal.transactionHash, {
          successStates: [
            TransactionFinalityStatus.ACCEPTED_ON_L2,
            TransactionFinalityStatus.ACCEPTED_ON_L1,
          ],
        }),
      );
    } else {
      const recovered = await findRecoveryReceipt(provider, stage);
      receipt = recovered.receipt;
      expectedTransactionHash = recovered.transactionHash;
    }
  }

  const transactionHash = await finalizeAcceptedSignalBatch(finalizedStore, {
    helperAddress,
    expectedTransactionHash,
    artifact: stage.artifact,
    artifactSha256: stage.artifactSha256,
    artifactCid: stage.artifactCid,
    receipt,
  });
  await stageStore.clearSubmittedTransaction(stage, expectedTransactionHash);
  await stageStore.clearExact(stage.artifact.batch.sequence, stage.artifactSha256);
  return transactionHash;
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  anchorSignalBatch()
    .then((transactionHash) => {
      process.stdout.write(`${transactionHash}\n`);
    })
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : "Unknown anchor-batch error";
      process.stderr.write(`${message}\n`);
      process.exitCode = 1;
    });
}
