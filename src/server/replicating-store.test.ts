import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { pathToFileURL } from "node:url";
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
    reportCount: 1,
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

function childProcess(
  script: string,
  environment: Record<string, string>,
): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      ["--import", "tsx", "--input-type=module", "--eval", script],
      {
        cwd: process.cwd(),
        env: { ...process.env, ...environment },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => { stderr += chunk; });
    child.once("error", reject);
    child.once("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`replication child exited ${code}: ${stderr}`));
    });
  });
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

test("one unreadable local artifact does not block retries for the remaining entries", async () => {
  const directory = await makeDirectory();
  const received: Uint8Array[] = [];
  const store = new ReplicatingContentStore(
    directory,
    targetFrom(async (bytes) => {
      received.push(Uint8Array.from(bytes));
      throw new Error("temporary failure");
    }),
    () => new Date("2026-07-28T14:05:00.000Z"),
  );
  await store.putPublicArtifact(REPORT);
  await store.putPublicArtifact(BATCH);
  const reportDigest = sha256HexBytes(canonicalBytes(REPORT));
  await rm(path.join(directory, "public", `sha256-${reportDigest.slice(2)}.json`));

  received.length = 0;
  await assert.rejects(store.retryPending(), /Unreadable local artifacts during retry/);

  assert.deepEqual(received, [canonicalBytes(BATCH)]);
  const ledger = await readLedger(directory);
  assert.equal(ledger[sha256HexBytes(canonicalBytes(BATCH))].attempts, 2);
  assert.equal(ledger[reportDigest].attempts, 1);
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

test("two store instances preserve ledger entries while independent uploads overlap", async () => {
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

  assert.equal(secondEnteredBeforeRelease, true);
  assert.deepEqual(order.slice(0, 2), ["first:start", "second:start"]);
  assert.deepEqual(
    Object.keys(await readLedger(directory)).sort(),
    [REPORT, BATCH]
      .map((artifact) => sha256HexBytes(canonicalBytes(artifact)))
      .sort(),
  );
});

test("separate Node processes cannot lose independent replication ledger entries", async () => {
  const directory = await makeDirectory();
  const secondReport: ReleasedReportArtifact = {
    ...REPORT,
    postId: "post-subprocess",
    reportId: "report-subprocess",
  };
  const storeUrl = pathToFileURL(path.join(process.cwd(), "src/server/replicating-store.ts")).href;
  const canonicalUrl = pathToFileURL(path.join(process.cwd(), "src/domain/canonical.ts")).href;
  const cidUrl = pathToFileURL(path.join(process.cwd(), "src/domain/cid.ts")).href;
  const script = `
    import { writeFile, readdir } from "node:fs/promises";
    import path from "node:path";
    const storeModule = await import(${JSON.stringify(storeUrl)});
    const { ReplicatingContentStore } = storeModule.default ?? storeModule;
    const canonicalModule = await import(${JSON.stringify(canonicalUrl)});
    const { sha256HexBytes } = canonicalModule.default ?? canonicalModule;
    const cidModule = await import(${JSON.stringify(cidUrl)});
    const { cidV1FromSha256Hex } = cidModule.default ?? cidModule;
    const root = process.env.CANARY_TEST_ROOT;
    const name = process.env.CANARY_TEST_NAME;
    const artifact = JSON.parse(Buffer.from(process.env.CANARY_TEST_ARTIFACT, "base64url").toString("utf8"));
    const store = new ReplicatingContentStore(root, {
      async putBytes(bytes) {
        await writeFile(path.join(root, name + ".ready"), "ready");
        for (;;) {
          const ready = (await readdir(root)).filter((entry) => entry.endsWith(".ready"));
          if (ready.length === 2) break;
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
        return { cid: cidV1FromSha256Hex(sha256HexBytes(bytes)) };
      },
    });
    await store.putPublicArtifact(artifact);
  `;
  const encode = (artifact: ReleasedReportArtifact) =>
    Buffer.from(JSON.stringify(artifact)).toString("base64url");

  await Promise.all([
    childProcess(script, {
      CANARY_TEST_ROOT: directory,
      CANARY_TEST_NAME: "first",
      CANARY_TEST_ARTIFACT: encode(REPORT),
    }),
    childProcess(script, {
      CANARY_TEST_ROOT: directory,
      CANARY_TEST_NAME: "second",
      CANARY_TEST_ARTIFACT: encode(secondReport),
    }),
  ]);

  const ledger = await readLedger(directory);
  const expectedDigests = [REPORT, secondReport].map((artifact) =>
    sha256HexBytes(canonicalBytes(artifact))
  );
  assert.deepEqual(Object.keys(ledger).sort(), expectedDigests.sort());
  assert.deepEqual(
    expectedDigests.map((digest) => ledger[digest].state),
    ["replicated", "replicated"],
  );
});

test("a live ledger lock times out without mutation and a stale dead-owner lock is reclaimed", async () => {
  const liveDirectory = await makeDirectory();
  const lockOptions = { timeoutMs: 50, pollMs: 5, staleMs: 10 };
  const createStore = (directory: string) => new (
    ReplicatingContentStore as unknown as new (
      root: string,
      target: ReplicationTarget,
      now?: () => Date,
      options?: typeof lockOptions,
    ) => ReplicatingContentStore
  )(
    directory,
    targetFrom(async (bytes) => ({ cid: rawCid(bytes) })),
    undefined,
    lockOptions,
  );
  const writeLock = async (directory: string, pid: number, acquiredAt: string) => {
    const lockDirectory = path.join(directory, "replication.json.lock");
    await mkdir(lockDirectory, { recursive: true });
    await writeFile(path.join(lockDirectory, "owner.json"), JSON.stringify({
      version: "canary-replication-ledger-lock-v1",
      ownerId: "test-owner",
      pid,
      target: path.join(directory, "replication.json"),
      acquiredAt,
    }));
    return lockDirectory;
  };

  await writeLock(liveDirectory, process.pid, new Date().toISOString());
  await assert.rejects(createStore(liveDirectory).putPublicArtifact(REPORT), /lock.*timed out/i);
  await assert.rejects(access(path.join(liveDirectory, "replication.json")), { code: "ENOENT" });

  const staleDirectory = await makeDirectory();
  const staleLock = await writeLock(
    staleDirectory,
    2_147_483_647,
    "2000-01-01T00:00:00.000Z",
  );
  assert.equal((await createStore(staleDirectory).putPublicArtifact(REPORT)).replication, "replicated");
  await assert.rejects(access(staleLock), { code: "ENOENT" });
});

test("publishes a complete canonical lock atomically while orphan install directories remain inert", async () => {
  const directory = await makeDirectory();
  const lockDirectory = path.join(directory, "replication.json.lock");
  const orphanInstall = `${lockDirectory}.orphan.pending`;
  const target = path.join(directory, "replication.json");
  await mkdir(orphanInstall, { recursive: true });
  let observedCompleteLock = false;
  const lockOptions = { timeoutMs: 80, pollMs: 5, staleMs: 0 };
  const store = new (
    ReplicatingContentStore as unknown as new (
      root: string,
      target: ReplicationTarget,
      now?: () => Date,
      options?: typeof lockOptions & { afterLockPublish?: () => Promise<void> },
    ) => ReplicatingContentStore
  )(
    directory,
    targetFrom(async (bytes) => ({ cid: rawCid(bytes) })),
    undefined,
    {
      ...lockOptions,
      afterLockPublish: async () => {
        assert.deepEqual(await readdir(lockDirectory), ["owner.json"]);
        const owner = JSON.parse(
          await readFile(path.join(lockDirectory, "owner.json"), "utf8"),
        ) as Record<string, unknown>;
        assert.equal(owner.version, "canary-replication-ledger-lock-v1");
        assert.equal(owner.pid, process.pid);
        assert.equal(owner.target, target);
        assert.equal(typeof owner.ownerId, "string");
        observedCompleteLock = true;
      },
    },
  );

  assert.equal((await store.putPublicArtifact(REPORT)).replication, "replicated");
  assert.equal(observedCompleteLock, true);
  assert.deepEqual(await readdir(orphanInstall), []);
  await assert.rejects(access(lockDirectory), { code: "ENOENT" });
});

test("a legacy empty canonical lock fails closed without consuming orphan install directories", async () => {
  const directory = await makeDirectory();
  const lockDirectory = path.join(directory, "replication.json.lock");
  const orphanInstall = `${lockDirectory}.orphan.pending`;
  await mkdir(lockDirectory, { recursive: true });
  await mkdir(orphanInstall, { recursive: true });
  const lockOptions = { timeoutMs: 30, pollMs: 5, staleMs: 0 };
  const store = new (
    ReplicatingContentStore as unknown as new (
      root: string,
      target: ReplicationTarget,
      now?: () => Date,
      options?: typeof lockOptions,
    ) => ReplicatingContentStore
  )(
    directory,
    targetFrom(async (bytes) => ({ cid: rawCid(bytes) })),
    undefined,
    lockOptions,
  );

  await assert.rejects(store.putPublicArtifact(REPORT), /lock.*timed out/i);
  assert.deepEqual(await readdir(lockDirectory), []);
  assert.deepEqual(await readdir(orphanInstall), []);
  await assert.rejects(access(path.join(directory, "replication.json")), { code: "ENOENT" });
});

test("an existing tombstone prevents stale authorization from moving a replacement live lock", async () => {
  const directory = await makeDirectory();
  const lockDirectory = path.join(directory, "replication.json.lock");
  const target = path.join(directory, "replication.json");
  const lockOptions = { timeoutMs: 80, pollMs: 5, staleMs: 0 };
  let replaced = false;
  let liveRaw = "";
  const replaceWithLiveOwner = async () => {
    if (replaced) return;
    replaced = true;
    await rm(lockDirectory, { recursive: true });
    await mkdir(lockDirectory);
    liveRaw = owner("replacement-live-owner", process.pid, new Date().toISOString());
    await writeFile(path.join(lockDirectory, "owner.json"), liveRaw);
  };
  const store = new (
    ReplicatingContentStore as unknown as new (
      root: string,
      target: ReplicationTarget,
      now?: () => Date,
      options?: typeof lockOptions & { beforeStaleTakeover?: () => Promise<void> },
    ) => ReplicatingContentStore
  )(
    directory,
    targetFrom(async (bytes) => ({ cid: rawCid(bytes) })),
    undefined,
    { ...lockOptions, beforeStaleTakeover: replaceWithLiveOwner },
  );
  const owner = (
    ownerId: string,
    pid: number,
    acquiredAt: string,
  ) => JSON.stringify({
    version: "canary-replication-ledger-lock-v1",
    ownerId,
    pid,
    target,
    acquiredAt,
  });
  await mkdir(lockDirectory, { recursive: true });
  await writeFile(
    path.join(lockDirectory, "owner.json"),
    owner("stale-owner", 2_147_483_647, "2000-01-01T00:00:00.000Z"),
  );
  const tombstone = path.join(
    `${lockDirectory}.reclaimed`,
    createHash("sha256").update("stale-owner").digest("hex"),
  );
  await mkdir(tombstone, { recursive: true });
  await writeFile(path.join(tombstone, "owner.json"), "permanent tombstone");

  await assert.rejects(store.putPublicArtifact(REPORT), /lock.*timed out/i);
  assert.equal(replaced, true);
  assert.equal(await readFile(path.join(lockDirectory, "owner.json"), "utf8"), liveRaw);
  assert.equal(await readFile(path.join(tombstone, "owner.json"), "utf8"), "permanent tombstone");
  await assert.rejects(access(target), { code: "ENOENT" });
});

test("an orphaned tombstone with no canonical lock still permits acquisition", async () => {
  const directory = await makeDirectory();
  const lockDirectory = path.join(directory, "replication.json.lock");
  const tombstone = path.join(
    `${lockDirectory}.reclaimed`,
    createHash("sha256").update("stale-owner").digest("hex"),
  );
  await mkdir(tombstone, { recursive: true });
  await writeFile(path.join(tombstone, "owner.json"), "orphaned tombstone");
  const lockOptions = { timeoutMs: 30, pollMs: 5, staleMs: 0 };
  const store = new (
    ReplicatingContentStore as unknown as new (
      root: string,
      target: ReplicationTarget,
      now?: () => Date,
      options?: typeof lockOptions,
    ) => ReplicatingContentStore
  )(
    directory,
    targetFrom(async (bytes) => ({ cid: rawCid(bytes) })),
    undefined,
    lockOptions,
  );

  assert.equal((await store.putPublicArtifact(REPORT)).replication, "replicated");
  assert.equal(await readFile(path.join(tombstone, "owner.json"), "utf8"), "orphaned tombstone");
  await assert.rejects(access(lockDirectory), { code: "ENOENT" });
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
