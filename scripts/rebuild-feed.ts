import { writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import {
  RpcProvider,
  hash,
  num,
  typedData as typedDataUtils,
  type TypedData,
} from "starknet";
import {
  rebuildVerifiedFeed,
  type BatchAnchoredEventInput,
  type ReportPublishedEventInput,
} from "@/domain/rebuild";

const REPORT_PUBLISHED_SELECTOR = num.toHex(hash.getSelectorFromName("ReportPublished"));
const BATCH_ANCHORED_SELECTOR = num.toHex(hash.getSelectorFromName("BatchAnchored"));
const STARK_FIELD_PRIME = (1n << 251n) + (17n << 192n) + 1n;
const VALID_SHORT_STRING = 0x56414c4944n;
const MAX_EVENT_PAGES = 10_000;

export interface RebuildFeedOptions {
  rpcUrl: string;
  helperAddress: string;
  ipfsGateway: string;
  out: string;
}

interface EventFilter {
  from_block: { block_number: 0 };
  to_block: "latest";
  address: string;
  keys: string[][];
  chunk_size: 100;
  continuation_token?: string;
}

interface ContractCall {
  contractAddress: string;
  entrypoint: string;
  calldata: string[];
}

export interface RebuildRpcSource {
  getEvents(filter: EventFilter): Promise<unknown>;
  callContract(call: ContractCall): Promise<unknown>;
}

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function httpUrl(value: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} must be an HTTP(S) URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${label} must be an HTTP(S) URL`);
  }
  return parsed.toString();
}

function normalizedFelt(value: unknown, label: string, nonzero = false): string {
  if (typeof value !== "string" || !/^0[xX][0-9a-fA-F]+$/.test(value)) {
    throw new Error(`INVALID_${label}`);
  }
  let numeric: bigint;
  try {
    numeric = BigInt(value);
  } catch {
    throw new Error(`INVALID_${label}`);
  }
  if (numeric < 0n || numeric >= STARK_FIELD_PRIME || (nonzero && numeric === 0n)) {
    throw new Error(`INVALID_${label}`);
  }
  return `0x${numeric.toString(16)}`;
}

export function parseRebuildFeedArgs(argv: readonly string[]): RebuildFeedOptions {
  const values = new Map<string, string>();
  const allowed = new Set([
    "--rpc-url",
    "--helper-address",
    "--ipfs-gateway",
    "--out",
  ]);
  for (let index = 0; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!allowed.has(flag) || value === undefined || value.startsWith("--")) {
      throw new Error(`Unknown or incomplete rebuild-feed argument: ${flag}`);
    }
    if (values.has(flag)) throw new Error(`Duplicate rebuild-feed argument: ${flag}`);
    values.set(flag, value);
  }

  const rpc = values.get("--rpc-url")?.trim();
  const helper = values.get("--helper-address")?.trim();
  if (!rpc) throw new Error("--rpc-url is required");
  if (!helper) throw new Error("--helper-address is required");
  const out = values.get("--out")?.trim() ?? "feed.json";
  if (!out) throw new Error("--out must not be empty");
  return {
    rpcUrl: httpUrl(rpc, "--rpc-url"),
    helperAddress: normalizedFelt(helper, "HELPER_ADDRESS", true),
    ipfsGateway: httpUrl(
      values.get("--ipfs-gateway")?.trim() || "https://ipfs.io",
      "--ipfs-gateway",
    ),
    out,
  };
}

interface RpcEvent {
  fromAddress: string;
  blockNumber: number;
  transactionHash?: string;
  keys: string[];
  data: string[];
}

function parseRpcBlockNumber(value: unknown): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    Object.is(value, -0)
  ) {
    throw new Error("INVALID_RPC_EVENT_BLOCK_NUMBER");
  }
  return value;
}

function parseRpcEvent(value: unknown, helperAddress: string): RpcEvent {
  const event = record(value);
  if (!event || !Array.isArray(event.keys) || !Array.isArray(event.data)) {
    throw new Error("MALFORMED_RPC_EVENT");
  }
  const fromAddress = normalizedFelt(event.from_address, "RPC_EVENT_EMITTER", true);
  if (event.from_address !== fromAddress) throw new Error("NONCANONICAL_RPC_EVENT_FELT");
  if (fromAddress !== helperAddress) throw new Error("RPC_EVENT_HELPER_MISMATCH");
  const acceptedBlockNumber = parseRpcBlockNumber(event.block_number);
  const transactionHash = event.transaction_hash === undefined
    ? undefined
    : normalizedFelt(event.transaction_hash, "RPC_EVENT_TRANSACTION_HASH", true);
  if (event.transaction_hash !== undefined && event.transaction_hash !== transactionHash) {
    throw new Error("NONCANONICAL_RPC_EVENT_FELT");
  }
  const keys = event.keys.map((part, index) => {
    const normalized = normalizedFelt(part, `RPC_EVENT_KEY_${index}`);
    if (part !== normalized) throw new Error("NONCANONICAL_RPC_EVENT_FELT");
    return normalized;
  });
  const data = event.data.map((part, index) => {
    const normalized = normalizedFelt(part, `RPC_EVENT_DATA_${index}`);
    if (part !== normalized) throw new Error("NONCANONICAL_RPC_EVENT_FELT");
    return normalized;
  });
  return { fromAddress, blockNumber: acceptedBlockNumber, transactionHash, keys, data };
}

async function allEvents(
  source: RebuildRpcSource,
  helperAddress: string,
  selector: string,
): Promise<RpcEvent[]> {
  const events: RpcEvent[] = [];
  const tokens = new Set<string>();
  let continuationToken: string | undefined;
  for (let pageNumber = 0; ; pageNumber += 1) {
    if (pageNumber >= MAX_EVENT_PAGES) throw new Error("RPC_EVENT_PAGE_LIMIT_EXCEEDED");
    const pageValue = await source.getEvents({
      from_block: { block_number: 0 },
      to_block: "latest",
      address: helperAddress,
      keys: [[selector]],
      chunk_size: 100,
      ...(continuationToken === undefined
        ? {}
        : { continuation_token: continuationToken }),
    });
    const page = record(pageValue);
    if (!page || !Array.isArray(page.events)) {
      throw new Error("MALFORMED_RPC_EVENT_PAGE");
    }
    events.push(...page.events.map((event) => parseRpcEvent(event, helperAddress)));
    const next = page.continuation_token;
    if (next === undefined) return events;
    if (typeof next !== "string" || next.length === 0) {
      throw new Error("MALFORMED_RPC_CONTINUATION_TOKEN");
    }
    if (tokens.has(next)) throw new Error("RPC_CONTINUATION_TOKEN_CYCLE");
    tokens.add(next);
    continuationToken = next;
  }
}

export async function collectRebuildChainData(
  source: RebuildRpcSource,
  helperAddressInput: string,
): Promise<{
  operatorAttestationPublicKey: string;
  reportEvents: ReportPublishedEventInput[];
  batchEvents: BatchAnchoredEventInput[];
}> {
  const helperAddress = normalizedFelt(helperAddressInput, "HELPER_ADDRESS", true);
  const [reportValues, batchValues, operatorValue] = await Promise.all([
    allEvents(source, helperAddress, REPORT_PUBLISHED_SELECTOR),
    allEvents(source, helperAddress, BATCH_ANCHORED_SELECTOR),
    source.callContract({
      contractAddress: helperAddress,
      entrypoint: "get_operator_attestation_public_key",
      calldata: [],
    }),
  ]);
  if (!Array.isArray(operatorValue) || operatorValue.length !== 1) {
    throw new Error("MALFORMED_OPERATOR_ATTESTATION_PUBLIC_KEY_RESPONSE");
  }
  const operatorAttestationPublicKey = normalizedFelt(
    operatorValue[0],
    "OPERATOR_ATTESTATION_PUBLIC_KEY",
    true,
  );
  const reportEvents = reportValues.map((event) => {
    if (
      event.keys.length !== 3 ||
      event.data.length !== 3 ||
      event.transactionHash === undefined ||
      event.keys[0] !== REPORT_PUBLISHED_SELECTOR
    ) {
      throw new Error("MALFORMED_REPORT_PUBLISHED_EVENT");
    }
    return {
      emitter: event.fromAddress,
      blockNumber: event.blockNumber,
      transactionHash: event.transactionHash,
      reportSequence: event.keys[1],
      reportIdHash: event.keys[2],
      artifactSha256High: event.data[0],
      artifactSha256Low: event.data[1],
      authorPublicKeyHash: event.data[2],
    };
  });
  const batchEvents = batchValues.map((event) => {
    if (
      event.keys.length !== 2 ||
      event.data.length !== 5 ||
      event.keys[0] !== BATCH_ANCHORED_SELECTOR
    ) {
      throw new Error("MALFORMED_BATCH_ANCHORED_EVENT");
    }
    return {
      emitter: event.fromAddress,
      blockNumber: event.blockNumber,
      sequence: event.keys[1],
      reportCount: event.data[0],
      artifactSha256High: event.data[1],
      artifactSha256Low: event.data[2],
      previousBatchSha256High: event.data[3],
      previousBatchSha256Low: event.data[4],
    };
  });
  return { operatorAttestationPublicKey, reportEvents, batchEvents };
}

export async function fetchArtifactFromGateway(
  gateway: string,
  cid: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Uint8Array> {
  const response = await fetchImpl(new URL(`ipfs/${encodeURIComponent(cid)}`, gateway));
  if (!response || typeof response.ok !== "boolean" || typeof response.status !== "number") {
    throw new Error("MALFORMED_IPFS_RESPONSE");
  }
  if (!response.ok) throw new Error(`IPFS_FETCH_FAILED: ${response.status}`);
  if (typeof response.arrayBuffer !== "function") throw new Error("MALFORMED_IPFS_RESPONSE");
  let body: ArrayBuffer;
  try {
    body = await response.arrayBuffer();
  } catch (error) {
    throw new Error("IPFS_RESPONSE_BODY_FAILED", { cause: error });
  }
  return new Uint8Array(body);
}

export async function runRebuildFeed(
  options: RebuildFeedOptions,
  dependencies: {
    source: RebuildRpcSource;
    fetchImpl?: typeof fetch;
    writeOutput?: (outputPath: string, contents: string) => Promise<void>;
  },
): Promise<number> {
  const chain = await collectRebuildChainData(dependencies.source, options.helperAddress);
  const posts = await rebuildVerifiedFeed({
    helperAddress: options.helperAddress,
    operatorAttestationPublicKey: chain.operatorAttestationPublicKey,
    reportEvents: chain.reportEvents,
    batchEvents: chain.batchEvents,
    sort: "hot",
    fetchArtifactBytes: (cid) => fetchArtifactFromGateway(
      options.ipfsGateway,
      cid,
      dependencies.fetchImpl,
    ),
    verifyWalletVote: async (vote, typedData) => {
      try {
        const messageHash = typedDataUtils.getMessageHash(
          typedData as unknown as TypedData,
          vote.walletAddress,
        );
        const result = await dependencies.source.callContract({
          contractAddress: vote.walletAddress,
          entrypoint: "is_valid_signature",
          calldata: [
            num.toHex(messageHash),
            num.toHex(vote.signature.length),
            ...vote.signature.map((part) => num.toHex(num.toBigInt(part))),
          ],
        });
        if (
          !Array.isArray(result) ||
          result.length !== 1 ||
          typeof result[0] !== "string"
        ) return false;
        const verdict = num.toBigInt(result[0]);
        return verdict === VALID_SHORT_STRING || verdict === 1n;
      } catch {
        return false;
      }
    },
  });
  const output = `${JSON.stringify({ posts }, null, 2)}\n`;
  if (dependencies.writeOutput) {
    await dependencies.writeOutput(options.out, output);
  } else {
    await writeFile(options.out, output, { encoding: "utf8", mode: 0o600 });
  }
  return posts.length;
}

async function main(): Promise<number> {
  const options = parseRebuildFeedArgs(process.argv.slice(2));
  const provider = new RpcProvider({ nodeUrl: options.rpcUrl });
  const source: RebuildRpcSource = {
    getEvents(filter) {
      return provider.getEvents(filter);
    },
    callContract(call) {
      return provider.callContract(call);
    },
  };
  return runRebuildFeed(options, { source });
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isEntrypoint) {
  main()
    .then((count) => {
      process.stdout.write(`Rebuilt ${count} verified posts\n`);
    })
    .catch((error: unknown) => {
      const message = error instanceof Error ? error.message : "Unknown rebuild-feed error";
      process.stderr.write(`${message}\n`);
      process.exitCode = 1;
    });
}
