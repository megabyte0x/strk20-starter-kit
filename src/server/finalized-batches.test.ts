import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "@/domain/cid";
import type { SignedSignalBatchArtifact } from "@/domain/types";
import {
  FileFinalizedBatchStore,
  type FinalizeSignalBatchInput,
} from "./finalized-batches";

const temporaryDirectories: string[] = [];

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
  return {
    version: "canary-signed-signal-batch-v1",
    batch: {
      sequence,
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
    },
    attestation: { r: `0x${sequence + 3}`, s: `0x${sequence + 4}` },
  };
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
      batchSha256High: rpcFelt(high),
      batchSha256Low: rpcFelt(low),
      previousBatchSha256High: rpcFelt(previousHigh),
      previousBatchSha256Low: rpcFelt(previousLow),
    },
    ...overrides,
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
  const store = new FileFinalizedBatchStore(directory, "0X0000000000000ABC");

  assert.equal(await store.latest(), null);
  await store.finalize(finalizeInput(first));
  assert.deepEqual(await store.latest(), first);

  assert.deepEqual(await readLedger(directory), {
    version: "canary-finalized-signal-ledger-v1",
    entries: [
      {
        artifact: first,
        artifactSha256: digest,
        artifactCid: cidV1FromSha256Hex(digest),
        transactionHash: "0xdd",
        helperAddress: "0xabc",
        event: {
          emitter: "0xabc",
          sequence: "0x0",
          batchSha256High: `0x${BigInt(high).toString(16)}`,
          batchSha256Low: `0x${BigInt(low).toString(16)}`,
          previousBatchSha256High: "0x0",
          previousBatchSha256Low: "0x0",
        },
      },
    ],
  });
  assert.deepEqual(await readdir(path.join(directory, "batches")), ["finalized.json"]);
});

test("serializes multiple instances sharing a ledger path without losing an append", async () => {
  const directory = await makeDirectory();
  const first = artifact(0, null, "first");
  const second = artifact(1, first, "second");
  const firstStore = new FileFinalizedBatchStore(directory, "0xabc");
  const secondStore = new FileFinalizedBatchStore(path.join(directory, "nested", ".."), "0x0abc");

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
  const store = new FileFinalizedBatchStore(directory, "0xabc");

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
  const store = new FileFinalizedBatchStore(directory, "0xabc");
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
    const store = new FileFinalizedBatchStore(directory, "0xabc");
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
    const store = new FileFinalizedBatchStore(directory, "0xabc");
    cases.push(["artifact SHA", () => store.finalize(finalizeInput(first, {
      artifactSha256: `0x${"22".repeat(32)}`,
    }))]);
  }
  {
    const directory = await makeDirectory();
    const store = new FileFinalizedBatchStore(directory, "0xabc");
    cases.push(["artifact CID", () => store.finalize(finalizeInput(first, {
      artifactCid: cidV1FromSha256Hex(`0x${"33".repeat(32)}`),
    }))]);
  }
  {
    const directory = await makeDirectory();
    const store = new FileFinalizedBatchStore(directory, "0xabc");
    cases.push(["transaction hash", () => store.finalize(finalizeInput(first, {
      transactionHash: "accepted-but-not-a-felt",
    }))]);
  }

  for (const [expected, operation] of cases) {
    await assert.rejects(operation(), new RegExp(expected, "i"));
  }
  assert.throws(
    () => new FileFinalizedBatchStore("/tmp/not-used", "not-a-helper"),
    /helper address/i,
  );
  assert.equal(digest.length, 66);
});

test("rejects a structurally valid artifact with duplicate snapshot identities", async () => {
  const directory = await makeDirectory();
  const store = new FileFinalizedBatchStore(directory, "0xabc");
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

test("fails closed on a corrupt existing ledger for reads and appends", async () => {
  const directory = await makeDirectory();
  const store = new FileFinalizedBatchStore(directory, "0xabc");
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
