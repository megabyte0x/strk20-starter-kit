import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import {
  signalBatchAttestationMessage,
  type SignatureVerifier,
} from "@/domain/availability";
import { sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "@/domain/cid";
import type { SignedSignalBatchArtifact } from "@/domain/types";
import {
  FileFinalizedBatchStore,
  LazyVerifiedFinalizedSignalReader,
  finalizeAcceptedSignalBatch,
  matchAcceptedBatchAnchoredReceipt,
  type FinalizeSignalBatchInput,
} from "./finalized-batches";

const temporaryDirectories: string[] = [];
const TEST_OPERATOR_PUBLIC_KEY = "0x777";
const testSignatureVerifier: SignatureVerifier = (publicKey, messageHash, signature) =>
  publicKey === TEST_OPERATOR_PUBLIC_KEY &&
  signature.r === messageHash &&
  signature.s === "0x1";

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true })),
  );
});

async function makeDirectory(): Promise<string> {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-finalized-batches-test-"));
  temporaryDirectories.push(directory);
  return directory;
}

function artifact(
  sequence: number,
  previous: SignedSignalBatchArtifact | null,
  marker = "a",
): SignedSignalBatchArtifact {
  const batch: SignedSignalBatchArtifact["batch"] = {
    sequence,
    reportCount: 1,
    previousBatchSha256: previous ? sha256Hex(previous) : null,
    generatedAt: `2026-07-28T18:0${sequence}:00.000Z`,
    votes: [
      {
        postId: `post-${marker}`,
        direction: "up",
        intentId: `intent-${marker}`,
        walletAddress: `0x${sequence + 1}`,
        signature: ["0x1", "0x2"],
        chainId: "SN_SEPOLIA",
        updatedAt: `2026-07-28T17:0${sequence}:00.000Z`,
      },
    ],
    tipAggregates: [
      { postId: `post-${marker}`, tipBoost: 1, walletTipPoints: [1], tipsOpen: true },
    ],
  };
  return {
    version: "canary-signed-signal-batch-v1",
    batch,
    attestation: { r: signalBatchAttestationMessage(batch), s: "0x1" },
  };
}

function finalizedStore(
  directory: string,
  helperAddress: string = "0xabc",
): FileFinalizedBatchStore {
  return new FileFinalizedBatchStore(
    directory,
    helperAddress,
    TEST_OPERATOR_PUBLIC_KEY,
    testSignatureVerifier,
  );
}

function rpcFelt(value: string | number | bigint): string {
  return `0X${BigInt(value).toString(16).toUpperCase().padStart(32, "0")}`;
}

function finalizeInput(
  value: SignedSignalBatchArtifact,
  overrides: Partial<FinalizeSignalBatchInput> = {},
): FinalizeSignalBatchInput {
  const digest = sha256Hex(value);
  const [high, low] = feltPairFromSha256Hex(digest);
  const [previousHigh, previousLow] = value.batch.previousBatchSha256
    ? feltPairFromSha256Hex(value.batch.previousBatchSha256)
    : (["0x0", "0x0"] as const);

  return {
    artifact: value,
    artifactSha256: digest,
    artifactCid: cidV1FromSha256Hex(digest),
    transactionHash: "0X00000000000000DD",
    event: {
      emitter: "0X0000000000000ABC",
      sequence: rpcFelt(value.batch.sequence),
      reportCount: rpcFelt(value.batch.reportCount),
      batchSha256High: rpcFelt(high),
      batchSha256Low: rpcFelt(low),
      previousBatchSha256High: rpcFelt(previousHigh),
      previousBatchSha256Low: rpcFelt(previousLow),
    },
    ...overrides,
  };
}

const BATCH_ANCHORED_SELECTOR =
  "0x22bdc51ddf143e4381e33dac6756446090c746a801c5db7f663aaeef2e885f1";

function acceptedReceipt(value: SignedSignalBatchArtifact): Record<string, unknown> {
  const digest = sha256Hex(value);
  const [high, low] = feltPairFromSha256Hex(digest);
  const [previousHigh, previousLow] = value.batch.previousBatchSha256
    ? feltPairFromSha256Hex(value.batch.previousBatchSha256)
    : (["0x0", "0x0"] as const);
  return {
    transaction_hash: "0X00000000000000DD",
    execution_status: "SUCCEEDED",
    finality_status: "ACCEPTED_ON_L2",
    events: [
      {
        from_address: "0X0000000000000ABC",
        keys: [BATCH_ANCHORED_SELECTOR, rpcFelt(value.batch.sequence)],
        data: [
          rpcFelt(value.batch.reportCount),
          rpcFelt(high),
          rpcFelt(low),
          rpcFelt(previousHigh),
          rpcFelt(previousLow),
        ],
      },
    ],
  };
}

async function readLedger(directory: string): Promise<{
  version: string;
  entries: Array<Record<string, unknown>>;
}> {
  return JSON.parse(
    await readFile(path.join(directory, "batches", "finalized.json"), "utf8"),
  ) as { version: string; entries: Array<Record<string, unknown>> };
}

test("latest returns only atomically finalized artifacts and round-trips normalized metadata", async () => {
  const directory = await makeDirectory();
  const first = artifact(0, null);
  const digest = sha256Hex(first);
  const [high, low] = feltPairFromSha256Hex(digest);
  const store = finalizedStore(directory, "0X0000000000000ABC");
  const expectedRecord = {
    artifact: first,
    artifactSha256: digest,
    artifactCid: cidV1FromSha256Hex(digest),
    transactionHash: "0xdd",
    helperAddress: "0xabc",
    event: {
      emitter: "0xabc",
      sequence: "0x0",
      reportCount: "0x1",
      batchSha256High: `0x${BigInt(high).toString(16)}`,
      batchSha256Low: `0x${BigInt(low).toString(16)}`,
      previousBatchSha256High: "0x0",
      previousBatchSha256Low: "0x0",
    },
  };

  assert.equal(await store.latest(), null);
  assert.equal(await store.latestRecord(), null);
  await store.finalize(finalizeInput(first));
  assert.deepEqual(await store.latest(), first);
  assert.deepEqual(await store.latestRecord(), expectedRecord);

  assert.deepEqual(await readLedger(directory), {
    version: "canary-finalized-signal-ledger-v1",
    entries: [expectedRecord],
  });
  assert.deepEqual(await readdir(path.join(directory, "batches")), ["finalized.json"]);
});

test("matches exactly one accepted helper BatchAnchored event", () => {
  const first = artifact(0, null);
  assert.deepEqual(
    matchAcceptedBatchAnchoredReceipt(acceptedReceipt(first), {
      helperAddress: "0xabc",
      expectedTransactionHash: "0X00000000000000DD",
      artifact: first,
      artifactSha256: sha256Hex(first),
    }),
    {
      transactionHash: "0xdd",
      event: finalizeInput(first).event,
    },
  );
});

test("rejects wrong receipt status, event identity, digest fields, field counts, and duplicates", () => {
  const first = artifact(0, null);
  const expected = {
    helperAddress: "0xabc",
    expectedTransactionHash: "0xdd",
    artifact: first,
    artifactSha256: sha256Hex(first),
  };
  const mutateCases: Array<(receipt: any) => void> = [
    (receipt) => { receipt.transaction_hash = "0xde"; },
    (receipt) => { receipt.execution_status = "REVERTED"; },
    (receipt) => { receipt.finality_status = "PRE_CONFIRMED"; },
    (receipt) => { receipt.events[0].from_address = "0xdef"; },
    (receipt) => { receipt.events[0].keys[0] = "0x123"; },
    (receipt) => { receipt.events[0].keys[1] = "0x1"; },
    (receipt) => { receipt.events[0].data[0] = "0x2"; },
    (receipt) => { receipt.events[0].data[1] = "0x1"; },
    (receipt) => { receipt.events[0].data[2] = "0x1"; },
    (receipt) => { receipt.events[0].data[3] = "0x1"; },
    (receipt) => { receipt.events[0].data[4] = "0x1"; },
    (receipt) => { receipt.events[0].keys.push("0x0"); },
    (receipt) => { receipt.events[0].data.push("0x0"); },
    (receipt) => { receipt.events = []; },
    (receipt) => { delete receipt.events; },
    (receipt) => { receipt.events.push(structuredClone(receipt.events[0])); },
  ];

  for (const mutate of mutateCases) {
    const receipt: any = acceptedReceipt(first);
    mutate(receipt);
    assert.throws(
      () => matchAcceptedBatchAnchoredReceipt(receipt, expected),
      /accepted matching BatchAnchored receipt/i,
    );
  }
});

test("does not expose a staged artifact as finalized before an accepted matching receipt", async () => {
  const directory = await makeDirectory();
  const store = finalizedStore(directory);
  const first = artifact(0, null);
  const input = finalizeInput(first);
  const rejected = acceptedReceipt(first);
  rejected.execution_status = "REVERTED";

  await assert.rejects(
    finalizeAcceptedSignalBatch(store, {
      helperAddress: "0xabc",
      expectedTransactionHash: "0xdd",
      artifact: first,
      artifactSha256: input.artifactSha256,
      artifactCid: input.artifactCid,
      receipt: rejected,
    }),
    /accepted matching BatchAnchored receipt/i,
  );
  assert.equal(await store.latest(), null);

  assert.equal(
    await finalizeAcceptedSignalBatch(store, {
      helperAddress: "0xabc",
      expectedTransactionHash: "0xdd",
      artifact: first,
      artifactSha256: input.artifactSha256,
      artifactCid: input.artifactCid,
      receipt: acceptedReceipt(first),
    }),
    "0xdd",
  );
  assert.deepEqual(await store.latest(), first);
});

test("serializes multiple instances sharing a ledger path without losing an append", async () => {
  const directory = await makeDirectory();
  const first = artifact(0, null, "first");
  const second = artifact(1, first, "second");
  const firstStore = finalizedStore(directory);
  const secondStore = finalizedStore(path.join(directory, "nested", ".."), "0x0abc");

  await Promise.all([
    firstStore.finalize(finalizeInput(first)),
    secondStore.finalize(finalizeInput(second, { transactionHash: "0x0de" })),
  ]);

  assert.deepEqual(await firstStore.latest(), second);
  assert.equal((await readLedger(directory)).entries.length, 2);
});

test("an exact retry is idempotent while a conflicting duplicate sequence is rejected", async () => {
  const directory = await makeDirectory();
  const first = artifact(0, null);
  const input = finalizeInput(first);
  const store = finalizedStore(directory);

  await store.finalize(input);
  await store.finalize(input);
  assert.equal((await readLedger(directory)).entries.length, 1);

  await assert.rejects(
    store.finalize(finalizeInput(artifact(0, null, "conflict"))),
    /conflicting finalized batch sequence/i,
  );
  assert.deepEqual(await store.latest(), first);
});

test("rejects sequence and signed-artifact linkage gaps", async () => {
  const directory = await makeDirectory();
  const store = finalizedStore(directory);
  const first = artifact(0, null);
  const gap = artifact(2, first, "gap");

  await assert.rejects(store.finalize(finalizeInput(gap)), /sequence gap/i);
  await store.finalize(finalizeInput(first));

  const wrongPrevious = {
    ...artifact(1, first, "wrong-link"),
    batch: {
      ...artifact(1, first, "wrong-link").batch,
      previousBatchSha256: `0x${"ff".repeat(32)}`,
    },
  };
  await assert.rejects(
    store.finalize(finalizeInput(wrongPrevious)),
    /signed-artifact linkage gap/i,
  );
});

test("rejects digest, previous digest, event sequence, and emitter mismatches", async () => {
  const cases: Array<[string, (input: FinalizeSignalBatchInput) => FinalizeSignalBatchInput]> = [
    ["event digest", (input) => ({
      ...input,
      event: { ...input.event, batchSha256Low: "0x1" },
    })],
    ["event previous digest", (input) => ({
      ...input,
      event: { ...input.event, previousBatchSha256Low: "0x1" },
    })],
    ["event sequence", (input) => ({
      ...input,
      event: { ...input.event, sequence: "0x1" },
    })],
    ["event emitter", (input) => ({
      ...input,
      event: { ...input.event, emitter: "0xdef" },
    })],
  ];

  for (const [expected, mutate] of cases) {
    const directory = await makeDirectory();
    const store = finalizedStore(directory);
    await assert.rejects(
      store.finalize(mutate(finalizeInput(artifact(0, null)))),
      new RegExp(expected, "i"),
    );
    assert.equal(await store.latest(), null);
  }
});

test("rejects artifact SHA/CID mismatches and invalid transaction/helper fields", async () => {
  const first = artifact(0, null);
  const digest = sha256Hex(first);
  const cases: Array<[string, () => Promise<unknown>]> = [];

  {
    const directory = await makeDirectory();
    const store = finalizedStore(directory);
    cases.push(["artifact SHA", () => store.finalize(finalizeInput(first, {
      artifactSha256: `0x${"22".repeat(32)}`,
    }))]);
  }
  {
    const directory = await makeDirectory();
    const store = finalizedStore(directory);
    cases.push(["artifact CID", () => store.finalize(finalizeInput(first, {
      artifactCid: cidV1FromSha256Hex(`0x${"33".repeat(32)}`),
    }))]);
  }
  {
    const directory = await makeDirectory();
    const store = finalizedStore(directory);
    cases.push(["transaction hash", () => store.finalize(finalizeInput(first, {
      transactionHash: "accepted-but-not-a-felt",
    }))]);
  }

  for (const [expected, operation] of cases) {
    await assert.rejects(operation(), new RegExp(expected, "i"));
  }
  assert.throws(
    () => new FileFinalizedBatchStore(
      "/tmp/not-used",
      "not-a-helper",
      TEST_OPERATOR_PUBLIC_KEY,
      testSignatureVerifier,
    ),
    /helper address/i,
  );
  assert.throws(
    () => new FileFinalizedBatchStore(
      "/tmp/not-used",
      "0xabc",
      "not-an-operator-key",
      testSignatureVerifier,
    ),
    /operator attestation public key/i,
  );
  assert.equal(digest.length, 66);
});

test("rejects a structurally valid artifact with duplicate snapshot identities", async () => {
  const directory = await makeDirectory();
  const store = finalizedStore(directory);
  const malformed = artifact(0, null);
  malformed.batch.votes.push({
    ...malformed.batch.votes[0],
    direction: "down",
    intentId: "duplicate-intent",
    walletAddress: "0x01",
  });

  await assert.rejects(
    store.finalize(finalizeInput(malformed)),
    /invalid signed signal batch artifact/i,
  );
});

test("rejects an invalid operator attestation before appending", async () => {
  const directory = await makeDirectory();
  const store = finalizedStore(directory);
  const forged = artifact(0, null);
  forged.attestation.s = "0x2";

  await assert.rejects(
    store.finalize(finalizeInput(forged)),
    /invalid signal batch attestation chain/i,
  );
  assert.equal(await store.latest(), null);
});

test("re-verifies a persisted attestation after restart", async () => {
  const directory = await makeDirectory();
  const first = artifact(0, null);
  await finalizedStore(directory).finalize(finalizeInput(first));
  const ledger = await readLedger(directory);
  const entry = ledger.entries[0] as unknown as {
    artifact: SignedSignalBatchArtifact;
    artifactSha256: string;
    artifactCid: string;
    event: {
      batchSha256High: string;
      batchSha256Low: string;
    };
  };
  entry.artifact.attestation.s = "0x2";
  entry.artifactSha256 = sha256Hex(entry.artifact);
  entry.artifactCid = cidV1FromSha256Hex(entry.artifactSha256);
  const [high, low] = feltPairFromSha256Hex(entry.artifactSha256);
  entry.event.batchSha256High = `0x${BigInt(high).toString(16)}`;
  entry.event.batchSha256Low = `0x${BigInt(low).toString(16)}`;
  await writeFile(
    path.join(directory, "batches", "finalized.json"),
    `${JSON.stringify(ledger)}\n`,
  );

  await assert.rejects(
    finalizedStore(directory).latest(),
    /malformed finalized batch ledger/i,
  );
});

test("snapshots artifact and event input before queued asynchronous work", async () => {
  const directory = await makeDirectory();
  const first = artifact(0, null, "first");
  const second = artifact(1, first, "second");
  const expectedSecond = JSON.parse(JSON.stringify(second)) as SignedSignalBatchArtifact;
  const firstStore = finalizedStore(directory);
  const secondStore = finalizedStore(path.join(directory, "nested", ".."));
  const firstWrite = firstStore.finalize(finalizeInput(first));
  const mutableInput = finalizeInput(second, { transactionHash: "0x0de" });

  const secondWrite = secondStore.finalize(mutableInput);
  mutableInput.artifact.batch.votes[0].intentId = "mutated-after-finalize";
  mutableInput.artifact.attestation.s = "0x2";
  mutableInput.event.batchSha256Low = "0x1";
  mutableInput.event.emitter = "0xdef";
  mutableInput.transactionHash = "0xfff";
  await Promise.all([firstWrite, secondWrite]);

  assert.deepEqual(await firstStore.latest(), expectedSecond);
  const ledger = await readLedger(directory);
  assert.equal(ledger.entries[1].transactionHash, "0xde");
  assert.equal(
    JSON.stringify(ledger.entries[1]).includes("mutated-after-finalize"),
    false,
  );
});

test("fails closed on a corrupt existing ledger for reads and appends", async () => {
  const directory = await makeDirectory();
  const store = finalizedStore(directory);
  const first = artifact(0, null);
  await store.finalize(finalizeInput(first));
  const ledger = await readLedger(directory);
  ledger.entries[0].artifactCid = "bcorrupt";
  await writeFile(
    path.join(directory, "batches", "finalized.json"),
    `${JSON.stringify(ledger)}\n`,
  );

  await assert.rejects(store.latest(), /malformed finalized batch ledger/i);
  await assert.rejects(
    store.finalize(finalizeInput(artifact(1, first))),
    /malformed finalized batch ledger/i,
  );
});

test("lazy finalized reads retry key initialization after a transient RPC failure", async () => {
  const directory = await makeDirectory();
  let keyReads = 0;
  const reader = new LazyVerifiedFinalizedSignalReader(
    directory,
    "0xabc",
    async () => {
      keyReads += 1;
      if (keyReads === 1) throw new Error("temporary helper RPC failure");
      return TEST_OPERATOR_PUBLIC_KEY;
    },
  );

  await assert.rejects(reader.latest(), /temporary helper RPC failure/);
  assert.equal(await reader.latest(), null);
  assert.equal(await reader.latest(), null);
  assert.equal(keyReads, 2, "the failed promise is cleared and the successful store remains cached");
});
