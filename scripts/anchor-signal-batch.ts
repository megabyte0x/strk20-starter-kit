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
  signSignalBatch,
  type StagedSignalBatchRecord,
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
  entrypoint: "get_operator_attestation_public_key" | "get_next_batch_sequence",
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

async function prepareStage(input: {
  dataDirectory: string;
  helperAddress: string;
  operatorPublicKey: string;
  operatorPrivateKey: string;
  previous: SignedSignalBatchArtifact | null;
  ipfsApiUrl?: string;
  now: () => Date;
}): Promise<{
  stageStore: FileSignalBatchStageStore;
  stage: StagedSignalBatchRecord;
}> {
  const stageStore = new FileSignalBatchStageStore(
    input.dataDirectory,
    input.helperAddress,
    input.operatorPublicKey,
  );
  const contentStore = selectContentStore({
    dataDirectory: input.dataDirectory,
    ipfsApiUrl: input.ipfsApiUrl,
  });
  const existing = await stageStore.load(input.previous);
  if (existing !== null) {
    const stored = await contentStore.putPublicArtifact(existing.artifact);
    if (stored.cid !== existing.artifactCid) {
      throw new Error("Staged signal batch content CID mismatch");
    }
    return { stageStore, stage: existing };
  }

  const state = await readExistingRepository(input.dataDirectory);
  const batch = assembleSignalBatch(state, input.previous, input.now().toISOString());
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

async function findRecoveryReceipt(
  provider: RpcProvider,
  stage: StagedSignalBatchRecord,
): Promise<{ receipt: unknown; transactionHash: string }> {
  const selector = num.toHex(hash.getSelectorFromName("BatchAnchored"));
  const sequence = num.toHex(stage.artifact.batch.sequence);
  const transactionHashes = new Set<string>();
  let continuationToken: string | undefined;

  do {
    const page = await provider.getEvents({
      from_block: { block_number: 0 },
      to_block: "latest",
      address: stage.helperAddress,
      keys: [[selector], [sequence]],
      chunk_size: 100,
      ...(continuationToken === undefined
        ? {}
        : { continuation_token: continuationToken }),
    });
    for (const event of page.events) {
      transactionHashes.add(event.transaction_hash);
    }
    continuationToken = page.continuation_token;
  } while (continuationToken !== undefined);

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
  const finalizedStore = new FileFinalizedBatchStore(
    dataDirectory,
    helperAddress,
    operatorPublicKey,
  );
  const previous = await finalizedStore.latest();
  const { stageStore, stage } = await prepareStage({
    dataDirectory,
    helperAddress,
    operatorPublicKey,
    operatorPrivateKey: operatorAttestationPrivateKey,
    previous,
    ipfsApiUrl: environment.CANARY_IPFS_API_URL,
    now,
  });

  const helperNextSequence = await helperView(
    provider,
    helperAddress,
    "get_next_batch_sequence",
  );
  const decision = decideSignalBatchSequence(
    helperNextSequence,
    stage.artifact.batch.sequence,
  );

  let receipt: unknown;
  let expectedTransactionHash: string;
  if (decision === "submit") {
    const account = new Account({
      provider,
      address: operatorAccountAddress,
      signer: operatorAccountPrivateKey,
    });
    const descriptor = buildSignalBatchAnchorCall(
      helperAddress,
      stage.artifact.batch.sequence,
      stage.artifactSha256,
    );
    const call: Call = {
      ...descriptor,
      calldata: [...descriptor.calldata],
    };
    const submitted = await account.execute(call);
    expectedTransactionHash = submitted.transaction_hash;
    receipt = unwrapReceipt(
      await provider.waitForTransaction(submitted.transaction_hash, {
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

  const transactionHash = await finalizeAcceptedSignalBatch(finalizedStore, {
    helperAddress,
    expectedTransactionHash,
    artifact: stage.artifact,
    artifactSha256: stage.artifactSha256,
    artifactCid: stage.artifactCid,
    receipt,
  });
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
