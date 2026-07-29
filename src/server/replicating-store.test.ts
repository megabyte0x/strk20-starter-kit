import assert from "node:assert/strict";
import { access, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { canonicalBytes, sha256HexBytes } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type {
  CiphertextEnvelope,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
} from "@/domain/types";
import type { ReplicationTarget } from "./ports";
import { ReplicatingContentStore } from "./replicating-store";

const REPORT: ReleasedReportArtifact = {
  version: "canary-released-report-v1",
  postId: "post-1",
  reportId: "report-1",
  organizationId: "org-1",
  reportHash: "0x123",
  authorPublicKey: "0x456",
  releaseSignature: { r: "0x1", s: "0x2" },
  publishedAt: "2026-07-28T13:00:00.000Z",
  confirmationKind: "chain",
  publicPackage: {
    title: "Public title",
    summary: "Public summary",
    body: "Public body",
    evidence: [{ label: "Receipt", url: "https://example.com/receipt" }],
  },
};

const BATCH: SignedSignalBatchArtifact = {
  version: "canary-signed-signal-batch-v1",
  batch: {
    sequence: 0,
    previousBatchSha256: null,
    generatedAt: "2026-07-28T13:05:00.000Z",
    votes: [
      {
        postId: "post-1",
        direction: "up",
        intentId: "intent-1",
        walletAddress: "0x789",
        signature: ["0x3", "0x4"],
        chainId: "SN_SEPOLIA",
        updatedAt: "2026-07-28T13:04:00.000Z",
      },
    ],
    tipAggregates: [
      { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
    ],
  },
  attestation: { r: "0x5", s: "0x6" },
};

const ENVELOPE: CiphertextEnvelope = {
  version: "canary-envelope-v1",
  algorithm: "RSA-OAEP-256+A256GCM",
  ephemeralPublicKey: "public-key",
  nonce: "nonce",
  ciphertext: "ciphertext",
};

interface LedgerRecord {
  state: "pending" | "replicated" | "failed";
  attempts: number;
  lastError?: string;
  updatedAt: string;
  cid: string;
}

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true })),
  );
});

async function makeDirectory(): Promise<string> {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-replicating-store-test-"));
  temporaryDirectories.push(directory);
  return directory;
}

function rawCid(bytes: Uint8Array): string {
  return cidV1FromSha256Hex(sha256HexBytes(bytes));
}

function targetFrom(
  putBytes: (bytes: Uint8Array) => Promise<{ cid: string }>,
): ReplicationTarget {
  return { putBytes };
}

async function readLedger(directory: string): Promise<Record<string, LedgerRecord>> {
  return JSON.parse(await readFile(path.join(directory, "replication.json"), "utf8")) as Record<
    string,
    LedgerRecord
  >;
}

async function localArtifactBytes(
  directory: string,
  artifact: ReleasedReportArtifact | SignedSignalBatchArtifact,
): Promise<Uint8Array> {
  const bytes = canonicalBytes(artifact);
  const digest = sha256HexBytes(bytes);
  return new Uint8Array(
    await readFile(path.join(directory, "public", `sha256-${digest.slice(2)}.json`)),
  );
}

test("replicates both public artifact versions as exact local canonical bytes", async () => {
  const directory = await makeDirectory();
  const received: Uint8Array[] = [];
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      received.push(Uint8Array.from(bytes));
      return { cid: rawCid(bytes) };
    }),
    () => new Date("2026-07-28T14:00:00.000Z"),
  );

  await store.putPublicArtifact(REPORT);
  await store.putPublicArtifact(BATCH);

  assert.deepEqual(received, [canonicalBytes(REPORT), canonicalBytes(BATCH)]);
  assert.deepEqual(await localArtifactBytes(directory, REPORT), received[0]);
  assert.deepEqual(await localArtifactBytes(directory, BATCH), received[1]);
});

test("stores locally and records pending before attempting remote replication", async () => {
  const directory = await makeDirectory();
  const expectedBytes = canonicalBytes(REPORT);
  const digest = sha256HexBytes(expectedBytes);
  let observed = false;
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      assert.deepEqual(await localArtifactBytes(directory, REPORT), expectedBytes);
      const ledger = await readLedger(directory);
      assert.deepEqual(ledger[digest], {
        state: "pending",
        attempts: 1,
        updatedAt: "2026-07-28T14:00:00.000Z",
        cid: rawCid(bytes),
      });
      observed = true;
      return { cid: rawCid(bytes) };
    }),
    () => new Date("2026-07-28T14:00:00.000Z"),
  );

  await store.putPublicArtifact(REPORT);
  assert.equal(observed, true);
});

test("successful replication records the deterministic raw CIDv1", async () => {
  const directory = await makeDirectory();
  const bytes = canonicalBytes(REPORT);
  const digest = sha256HexBytes(bytes);
  const cid = rawCid(bytes);
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async () => ({ cid })),
    () => new Date("2026-07-28T14:01:00.000Z"),
  );

  const localResult = await store.putPublicArtifact(REPORT);

  assert.deepEqual(localResult, { cid, replication: "replicated" });
  assert.deepEqual((await readLedger(directory))[digest], {
    state: "replicated",
    attempts: 1,
    updatedAt: "2026-07-28T14:01:00.000Z",
    cid,
  });
});

test("an exact retry never downgrades an already replicated artifact", async () => {
  const directory = await makeDirectory();
  const bytes = canonicalBytes(REPORT);
  let remoteCalls = 0;
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async () => {
      remoteCalls += 1;
      if (remoteCalls > 1) throw new Error("unexpected retry");
      return { cid: rawCid(bytes) };
    }),
    () => new Date("2026-07-28T14:01:00.000Z"),
  );

  assert.equal((await store.putPublicArtifact(REPORT)).replication, "replicated");
  assert.equal((await store.putPublicArtifact(REPORT)).replication, "replicated");
  assert.equal(remoteCalls, 1);
});

test("encrypted envelopes stay local only", async () => {
  const directory = await makeDirectory();
  let remoteCalls = 0;
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      remoteCalls += 1;
      return { cid: rawCid(bytes) };
    }),
  );

  await store.putEncryptedEnvelope(ENVELOPE);

  assert.equal(remoteCalls, 0);
  await assert.rejects(access(path.join(directory, "replication.json")), { code: "ENOENT" });
});

test("replication failure returns the durable local result and records failed", async () => {
  const directory = await makeDirectory();
  const bytes = canonicalBytes(REPORT);
  const digest = sha256HexBytes(bytes);
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async () => {
      throw new Error("IPFS unavailable");
    }),
    () => new Date("2026-07-28T14:02:00.000Z"),
  );

  assert.deepEqual(await store.putPublicArtifact(REPORT), {
    cid: rawCid(bytes),
    replication: "failed",
  });
  assert.deepEqual(await localArtifactBytes(directory, REPORT), bytes);
  assert.deepEqual((await readLedger(directory))[digest], {
    state: "failed",
    attempts: 1,
    lastError: "IPFS unavailable",
    updatedAt: "2026-07-28T14:02:00.000Z",
    cid: rawCid(bytes),
  });
});

test("retryPending retries failed and crash-left pending artifacts and increments attempts", async () => {
  const directory = await makeDirectory();
  const received: Uint8Array[] = [];
  let shouldFail = true;
  let now = "2026-07-28T14:03:00.000Z";
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      received.push(Uint8Array.from(bytes));
      if (shouldFail) throw new Error("temporary failure");
      return { cid: rawCid(bytes) };
    }),
    () => new Date(now),
  );
  await store.putPublicArtifact(REPORT);
  await store.putPublicArtifact(BATCH);
  const batchBytes = canonicalBytes(BATCH);
  const batchDigest = sha256HexBytes(batchBytes);
  const ledger = await readLedger(directory);
  ledger[batchDigest] = {
    ...ledger[batchDigest],
    state: "pending",
    lastError: undefined,
  };
  await writeFile(path.join(directory, "replication.json"), `${JSON.stringify(ledger)}\n`);

  shouldFail = false;
  now = "2026-07-28T14:04:00.000Z";
  received.length = 0;
  await store.retryPending();

  assert.deepEqual(received, [canonicalBytes(REPORT), canonicalBytes(BATCH)]);
  const retried = await readLedger(directory);
  for (const artifact of [REPORT, BATCH]) {
    const bytes = canonicalBytes(artifact);
    assert.deepEqual(retried[sha256HexBytes(bytes)], {
      state: "replicated",
      attempts: 2,
      updatedAt: "2026-07-28T14:04:00.000Z",
      cid: rawCid(bytes),
    });
  }
});

test("malformed and unversioned public values are rejected before local or remote writes", async () => {
  const directory = await makeDirectory();
  let remoteCalls = 0;
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      remoteCalls += 1;
      return { cid: rawCid(bytes) };
    }),
  );
  const invalidValues = [
    { ...REPORT, version: undefined },
    { ...REPORT, extra: "unsigned field" },
    { ...BATCH, batch: { ...BATCH.batch, sequence: -1 } },
    { batch: BATCH.batch, attestation: BATCH.attestation },
  ];

  for (const value of invalidValues) {
    await assert.rejects(
      store.putPublicArtifact(value as never),
      /Invalid public availability artifact/,
    );
  }

  assert.equal(remoteCalls, 0);
  await assert.rejects(access(path.join(directory, "public")), { code: "ENOENT" });
  await assert.rejects(access(path.join(directory, "replication.json")), { code: "ENOENT" });
});

test("concurrent artifact writes preserve every independent ledger record", async () => {
  const directory = await makeDirectory();
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      await new Promise((resolve) => setTimeout(resolve, bytes.length % 7));
      return { cid: rawCid(bytes) };
    }),
    () => new Date("2026-07-28T14:05:00.000Z"),
  );
  const secondReport: ReleasedReportArtifact = {
    ...REPORT,
    postId: "post-2",
    reportId: "report-2",
  };

  await Promise.all([
    store.putPublicArtifact(REPORT),
    store.putPublicArtifact(BATCH),
    store.putPublicArtifact(secondReport),
  ]);

  const ledger = await readLedger(directory);
  assert.deepEqual(
    Object.keys(ledger).sort(),
    [REPORT, BATCH, secondReport]
      .map((artifact) => sha256HexBytes(canonicalBytes(artifact)))
      .sort(),
  );
  assert.deepEqual(
    Object.values(ledger).map((entry) => entry.state),
    ["replicated", "replicated", "replicated"],
  );
});

test("two store instances serialize the same resolved ledger path without lost entries", async () => {
  const directory = await makeDirectory();
  const equivalentDirectory = path.join(directory, "nested", "..");
  const order: string[] = [];
  let releaseFirst!: () => void;
  let firstStarted!: () => void;
  let secondStarted!: () => void;
  const firstStartedPromise = new Promise<void>((resolve) => {
    firstStarted = resolve;
  });
  const releaseFirstPromise = new Promise<void>((resolve) => {
    releaseFirst = resolve;
  });
  const secondStartedPromise = new Promise<void>((resolve) => {
    secondStarted = resolve;
  });
  const firstStore = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      order.push("first:start");
      firstStarted();
      await releaseFirstPromise;
      order.push("first:end");
      return { cid: rawCid(bytes) };
    }),
  );
  const secondStore = new ReplicatingContentStore(
    equivalentDirectory,
    targetFrom(async (bytes) => {
      order.push("second:start");
      secondStarted();
      return { cid: rawCid(bytes) };
    }),
  );

  const firstWrite = firstStore.putPublicArtifact(REPORT);
  await firstStartedPromise;
  const secondWrite = secondStore.putPublicArtifact(BATCH);
  const secondEnteredBeforeRelease = await Promise.race([
    secondStartedPromise.then(() => true),
    new Promise<false>((resolve) => setTimeout(() => resolve(false), 100)),
  ]);
  releaseFirst();
  await Promise.all([firstWrite, secondWrite]);

  assert.equal(secondEnteredBeforeRelease, false);
  assert.deepEqual(order, ["first:start", "first:end", "second:start"]);
  assert.deepEqual(
    Object.keys(await readLedger(directory)).sort(),
    [REPORT, BATCH]
      .map((artifact) => sha256HexBytes(canonicalBytes(artifact)))
      .sort(),
  );
});

test("retry fails closed when local bytes are corrupt and never calls the target", async () => {
  const directory = await makeDirectory();
  let shouldFail = true;
  let remoteCalls = 0;
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      remoteCalls += 1;
      if (shouldFail) throw new Error("initial failure");
      return { cid: rawCid(bytes) };
    }),
  );
  await store.putPublicArtifact(REPORT);
  const bytes = canonicalBytes(REPORT);
  const digest = sha256HexBytes(bytes);
  await writeFile(
    path.join(directory, "public", `sha256-${digest.slice(2)}.json`),
    bytes.slice(0, -1),
  );
  shouldFail = false;

  await assert.rejects(store.retryPending(), /Local artifact integrity mismatch/);
  assert.equal(remoteCalls, 1);
  assert.equal((await readLedger(directory))[digest].state, "failed");
});

test("ledger round-trips atomically and malformed ledger content fails closed", async () => {
  const directory = await makeDirectory();
  const bytes = canonicalBytes(REPORT);
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async () => ({ cid: rawCid(bytes) })),
    () => new Date("2026-07-28T14:06:00.000Z"),
  );
  await store.putPublicArtifact(REPORT);

  const ledgerPath = path.join(directory, "replication.json");
  const rawLedger = await readFile(ledgerPath, "utf8");
  assert.equal(rawLedger.endsWith("\n"), true);
  assert.deepEqual(Object.keys(await readLedger(directory)), [sha256HexBytes(bytes)]);
  assert.equal((await readdir(directory)).some((name) => name.endsWith(".tmp")), false);

  await writeFile(ledgerPath, '{"not-a-digest":{"state":"replicated"}}\n');
  await assert.rejects(store.retryPending(), /Malformed replication ledger/);
});
