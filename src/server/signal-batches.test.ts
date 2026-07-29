import assert from "node:assert/strict";
import { access, mkdtemp, readFile, readdir, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { ec } from "starknet";
import { signalBatchAttestationMessage } from "@/domain/availability";
import { canonicalJson, sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "@/domain/cid";
import { verifyStarkSignature } from "@/domain/signatures";
import type {
  DatabaseState,
  SignalBatch,
  SignedSignalBatchArtifact,
  VoteRecord,
} from "@/domain/types";
import { FileFinalizedBatchStore } from "./finalized-batches";
import {
  FileSignalBatchStageStore,
  assertOperatorAttestationPublicKey,
  assembleSignalBatch,
  buildSignalBatchAnchorCall,
  decideSignalBatchSequence,
  deriveOperatorAttestationPublicKey,
  normalizeNonzeroStarkFieldElement,
  normalizeStarkCurvePrivateKey,
  reportFrontierForState,
  signSignalBatch,
} from "./signal-batches";

const GENERATED_AT = "2026-07-28T18:00:00.000Z";
const OPERATOR_PRIVATE_KEY = "0x123456789";
const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map(async (directory) => {
      const { rm } = await import("node:fs/promises");
      await rm(directory, { recursive: true });
    }),
  );
});

async function makeDirectory(): Promise<string> {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-batch-stage-test-"));
  temporaryDirectories.push(directory);
  return directory;
}

function stagedPath(directory: string, sequence: number): string {
  return path.join(directory, "batches", "staged", `${sequence}.json`);
}

function submittedPath(directory: string, sequence: number): string {
  return path.join(directory, "batches", "staged", `${sequence}.submitted.json`);
}

function previousArtifact(): SignedSignalBatchArtifact {
  return {
    version: "canary-signed-signal-batch-v1",
    batch: {
      sequence: 4,
      reportCount: 1,
      previousBatchSha256: `0x${"11".repeat(32)}`,
      generatedAt: "2026-07-28T17:00:00.000Z",
      votes: [
        {
          postId: "post-removed",
          direction: "up",
          intentId: "old-intent",
          walletAddress: "0x9",
          signature: ["0x1", "0x2"],
          chainId: "SN_SEPOLIA",
          updatedAt: "2026-07-28T16:00:00.000Z",
        },
      ],
      tipAggregates: [
        { postId: "post-removed", tipBoost: 5, walletTipPoints: [5], tipsOpen: true },
      ],
    },
    attestation: { r: "0x3", s: "0x4" },
  };
}

function vote(overrides: Partial<VoteRecord> = {}): VoteRecord {
  return {
    postId: "post-a",
    walletId: "wallet-hmac-vote-a",
    direction: "up",
    intentHash: "private-intent-hash",
    verificationKind: "chain",
    updatedAt: "2026-07-28T17:30:00.000Z",
    voterAddress: "0x000a",
    intentId: "intent-a",
    signature: ["0x0001", "0X0002"],
    chainId: "SN_SEPOLIA",
    ...overrides,
  };
}

function state(): DatabaseState {
  return {
    schemaVersion: 1,
    organizations: [
      {
        id: "org-1",
        name: "Organization",
        slug: "org",
        encryptionPublicKey: "0x1",
        rewardTokenAddress: "0x2",
        rewardTokenSymbol: "TST",
        minimumTip: "100",
        active: true,
        createdAt: "2026-07-28T00:00:00.000Z",
      },
    ],
    reports: [
      {
        id: "report-a",
        organizationId: "org-1",
        reportHash: "0x123",
        encryptedDigest: "forbidden-encrypted-digest",
        authorPublicKey: "0x4",
        authorSignature: { r: "0x5", s: "0x6" },
        envelope: {
          version: "canary-envelope-v1",
          algorithm: "secret-algorithm",
          ephemeralPublicKey: "forbidden-ephemeral-key",
          nonce: "forbidden-nonce",
          ciphertext: "forbidden-ciphertext",
        },
        storageCid: "forbidden-private-cid",
        commitmentTransactionHash: "forbidden-commitment-transaction",
        confirmationKind: "chain",
        status: "confirmed",
        createdAt: "2026-07-28T00:00:00.000Z",
      },
    ],
    posts: [
      {
        id: "post-b",
        reportId: "report-b",
        organizationId: "org-1",
        publicPackage: { title: "B", summary: "B", body: "B", evidence: [] },
        publicPackageCid: "public-b",
        publishedAt: "2026-07-28T12:00:00.000Z",
        confirmationKind: "chain",
        payoutState: "open",
        anchorReportSequence: 1,
        publicationStatus: "anchored",
      },
      {
        id: "post-a",
        reportId: "report-a",
        organizationId: "org-1",
        publicPackage: { title: "A", summary: "A", body: "A", evidence: [] },
        publicPackageCid: "public-a",
        publishedAt: "2026-07-28T11:00:00.000Z",
        confirmationKind: "chain",
        payoutState: "closed",
        payoutId: "forbidden-payout-id",
        anchorReportSequence: 0,
        publicationStatus: "anchored",
      },
      {
        id: "post-pending",
        reportId: "report-pending",
        organizationId: "org-1",
        publicPackage: { title: "P", summary: "P", body: "P", evidence: [] },
        publicPackageCid: "public-pending",
        publishedAt: "2026-07-28T13:00:00.000Z",
        confirmationKind: "chain",
        payoutState: "open",
        publicationStatus: "pending",
      },
    ],
    votes: [
      vote({
        postId: "post-b",
        walletId: "wallet-hmac-vote-b",
        voterAddress: "0X000B",
        signature: ["0X0004", "0x0005"],
        intentId: "intent-b",
        chainId: "SN_MAIN",
        updatedAt: "2026-07-28T17:31:00.000Z",
      }),
      vote(),
      vote({
        walletId: "legacy-wallet-hmac",
        voterAddress: "0xc",
        intentId: "legacy-intent",
        signature: ["0x7", "0x8"],
        chainId: undefined,
      }),
      vote({
        walletId: "none-wallet-hmac",
        direction: "none",
        voterAddress: "0xd",
        intentId: "none-intent",
      }),
      vote({
        postId: "post-pending",
        walletId: "pending-wallet-hmac",
        voterAddress: "0xe",
        intentId: "pending-intent",
      }),
    ],
    tips: [
      {
        id: "tip-a-1",
        postId: "post-a",
        walletId: "payer-hmac-a",
        amount: "100",
        transactionHash: "forbidden-tip-transaction-a1",
        status: "confirmed",
        reconciled: true,
        confirmationKind: "chain",
        createdAt: "2026-07-28T14:00:00.000Z",
      },
      {
        id: "tip-a-2",
        postId: "post-a",
        walletId: "payer-hmac-a",
        amount: "100",
        transactionHash: "forbidden-tip-transaction-a2",
        status: "confirmed",
        reconciled: true,
        confirmationKind: "chain",
        createdAt: "2026-07-28T14:01:00.000Z",
      },
      {
        id: "tip-below",
        postId: "post-a",
        walletId: "payer-hmac-below",
        amount: "99",
        transactionHash: "forbidden-tip-transaction-below",
        status: "confirmed",
        reconciled: true,
        confirmationKind: "chain",
        createdAt: "2026-07-28T14:02:00.000Z",
      },
      {
        id: "tip-large",
        postId: "post-a",
        walletId: "payer-hmac-large",
        amount: "400",
        transactionHash: "forbidden-tip-transaction-large",
        status: "confirmed",
        reconciled: true,
        confirmationKind: "chain",
        createdAt: "2026-07-28T14:03:00.000Z",
      },
      {
        id: "tip-failed",
        postId: "post-a",
        walletId: "payer-hmac-failed",
        amount: "999999",
        transactionHash: "forbidden-tip-transaction-failed",
        status: "failed",
        reconciled: true,
        confirmationKind: "chain",
        createdAt: "2026-07-28T14:04:00.000Z",
      },
      {
        id: "tip-unreconciled",
        postId: "post-a",
        walletId: "payer-hmac-unreconciled",
        amount: "999999",
        transactionHash: "forbidden-tip-transaction-unreconciled",
        status: "confirmed",
        reconciled: false,
        confirmationKind: "chain",
        createdAt: "2026-07-28T14:05:00.000Z",
      },
      {
        id: "tip-demo",
        postId: "post-a",
        walletId: "payer-hmac-demo",
        amount: "999999",
        transactionHash: "forbidden-tip-transaction-demo",
        status: "demo_confirmed",
        reconciled: true,
        confirmationKind: "demo",
        createdAt: "2026-07-28T14:06:00.000Z",
      },
    ],
    challenges: [],
    payouts: [],
  };
}

test("assembles a deterministic anchored-only full snapshot with anonymous tip points", () => {
  const prior = previousArtifact();
  const batch = assembleSignalBatch(state(), prior, GENERATED_AT, 2);

  const expected: SignalBatch = {
    sequence: 5,
    reportCount: 2,
    previousBatchSha256: sha256Hex(prior),
    generatedAt: GENERATED_AT,
    votes: [
      {
        postId: "post-a",
        direction: "up",
        intentId: "intent-a",
        walletAddress: "0xa",
        signature: ["0x1", "0x2"],
        chainId: "SN_SEPOLIA",
        updatedAt: "2026-07-28T17:30:00.000Z",
      },
      {
        postId: "post-b",
        direction: "up",
        intentId: "intent-b",
        walletAddress: "0xb",
        signature: ["0x4", "0x5"],
        chainId: "SN_MAIN",
        updatedAt: "2026-07-28T17:31:00.000Z",
      },
    ],
    tipAggregates: [
      { postId: "post-a", tipBoost: 5, walletTipPoints: [0, 2, 3], tipsOpen: false },
      { postId: "post-b", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
    ],
  };
  assert.deepEqual(batch, expected);

  const serialized = canonicalJson(batch);
  for (const forbidden of [
    "post-removed",
    "post-pending",
    "legacy-wallet-hmac",
    "payer-hmac-a",
    "100",
    "forbidden-tip-transaction",
    "forbidden-ciphertext",
    "forbidden-payout-id",
    "private-intent-hash",
  ]) {
    assert.equal(serialized.includes(forbidden), false, `snapshot leaked ${forbidden}`);
  }
});

test("uses current state as a full replacement rather than carrying prior signals", () => {
  const current = state();
  current.votes = [];
  current.tips = [];

  const batch = assembleSignalBatch(current, previousArtifact(), GENERATED_AT, 2);

  assert.deepEqual(batch.votes, []);
  assert.deepEqual(batch.tipAggregates, [
    { postId: "post-a", tipBoost: 0, walletTipPoints: [], tipsOpen: false },
    { postId: "post-b", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
  ]);
});

test("advances only through the contiguous repository-visible report prefix", () => {
  const current = state();
  current.posts.find((post) => post.id === "post-b")!.anchorReportSequence = 2;

  assert.equal(reportFrontierForState(current, 3, 0), 1);
  assert.deepEqual(
    assembleSignalBatch(current, null, GENERATED_AT, 1).tipAggregates.map((row) => row.postId),
    ["post-a"],
  );
  assert.throws(
    () => reportFrontierForState(current, 3, 2),
    /previously finalized report sequence 1 is missing/i,
  );
});

test("rejects an assembly frontier with a missing sequence or a rewind", () => {
  const current = state();
  current.posts.find((post) => post.id === "post-b")!.anchorReportSequence = 2;
  assert.throws(
    () => assembleSignalBatch(current, null, GENERATED_AT, 2),
    /missing anchored report sequence 1/i,
  );
  assert.throws(
    () => assembleSignalBatch(state(), previousArtifact(), GENERATED_AT, 0),
    /report frontier cannot decrease/i,
  );
});

test("rejects two persisted voters that normalize to the same wallet on one post", () => {
  const current = state();
  current.votes = [
    vote({ walletId: "hmac-one", voterAddress: "0x01" }),
    vote({ walletId: "hmac-two", voterAddress: "0X0001", intentId: "intent-two" }),
  ];

  assert.throws(
    () => assembleSignalBatch(current, null, GENERATED_AT, 2),
    /duplicate normalized voter/i,
  );
});

test("fails closed for complete but invalid proof data while omitting legacy rows", () => {
  const legacy = state();
  legacy.votes = [vote({ chainId: undefined })];
  assert.deepEqual(assembleSignalBatch(legacy, null, GENERATED_AT, 2).votes, []);

  const invalid = state();
  invalid.votes = [vote({ signature: ["not-a-felt", "0x2"] })];
  assert.throws(
    () => assembleSignalBatch(invalid, null, GENERATED_AT, 2),
    /invalid vote proof/i,
  );
});

test("derives the real Stark public key and emits a minimal valid attestation", () => {
  const batch = assembleSignalBatch(state(), null, GENERATED_AT, 2);
  const publicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const artifact = signSignalBatch(batch, OPERATOR_PRIVATE_KEY);

  assert.equal(publicKey, `0x${BigInt(ec.starkCurve.getStarkKey(OPERATOR_PRIVATE_KEY)).toString(16)}`);
  assert.equal(
    verifyStarkSignature(
      publicKey,
      signalBatchAttestationMessage(batch),
      artifact.attestation,
    ),
    true,
  );
  assert.match(artifact.attestation.r, /^0x(?:0|[1-9a-f][0-9a-f]*)$/);
  assert.match(artifact.attestation.s, /^0x(?:0|[1-9a-f][0-9a-f]*)$/);
  assert.equal(assertOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY, `0X000${publicKey.slice(2).toUpperCase()}`), publicKey);
  assert.throws(
    () => assertOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY, "0x123"),
    /operator attestation public key mismatch/i,
  );
});

test("atomically stages and reuses the exact signed artifact", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const store = new FileSignalBatchStageStore(directory, "0X000ABC", operatorPublicKey);
  const artifact = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  const digest = sha256Hex(artifact);
  const first = await store.stage(
    artifact,
    cidV1FromSha256Hex(digest),
    null,
  );

  assert.deepEqual(await store.load(null), first);
  assert.equal(first.artifactSha256, digest);
  assert.equal(first.artifactCid, cidV1FromSha256Hex(digest));
  assert.equal(first.helperAddress, "0xabc");
  assert.equal(first.operatorAttestationPublicKey, operatorPublicKey);
  assert.equal(
    await readFile(stagedPath(directory, 0), "utf8"),
    canonicalJson(first),
  );

  const laterState = state();
  laterState.posts.push({
    ...laterState.posts[0],
    id: "post-c",
    reportId: "report-c",
    anchorReportSequence: 2,
  });
  const later = signSignalBatch(
    assembleSignalBatch(laterState, null, "2026-07-28T18:01:00.000Z", 3),
    OPERATOR_PRIVATE_KEY,
  );
  assert.deepEqual(
    await store.stage(later, cidV1FromSha256Hex(sha256Hex(later)), null),
    first,
  );
  await store.clearExact(0, digest);
  assert.equal(await store.load(null), null);
});

test("stage rejects a validly signed report frontier below the finalized frontier", async () => {
  const directory = await makeDirectory();
  const previous = previousArtifact();
  const store = new FileSignalBatchStageStore(
    directory,
    "0xabc",
    deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY),
  );
  const rewind = signSignalBatch({
    sequence: previous.batch.sequence + 1,
    reportCount: 0,
    previousBatchSha256: sha256Hex(previous),
    generatedAt: GENERATED_AT,
    votes: [],
    tipAggregates: [],
  }, OPERATOR_PRIVATE_KEY);

  await assert.rejects(
    store.stage(rewind, cidV1FromSha256Hex(sha256Hex(rewind)), previous),
    /staged signal batch report frontier rewinds latest finalized artifact/i,
  );
});

test("load rejects a persisted validly signed report frontier rewind", async () => {
  const directory = await makeDirectory();
  const previous = previousArtifact();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const store = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  const valid = signSignalBatch({
    sequence: previous.batch.sequence + 1,
    reportCount: previous.batch.reportCount,
    previousBatchSha256: sha256Hex(previous),
    generatedAt: GENERATED_AT,
    votes: [],
    tipAggregates: [
      { postId: "post-a", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
    ],
  }, OPERATOR_PRIVATE_KEY);
  await store.stage(valid, cidV1FromSha256Hex(sha256Hex(valid)), previous);

  const rewind = signSignalBatch({
    ...valid.batch,
    reportCount: 0,
    votes: [],
    tipAggregates: [],
  }, OPERATOR_PRIVATE_KEY);
  const rewindDigest = sha256Hex(rewind);
  await writeFile(stagedPath(directory, rewind.batch.sequence), canonicalJson({
    version: "canary-staged-signal-batch-v1",
    helperAddress: "0xabc",
    operatorAttestationPublicKey: operatorPublicKey,
    artifact: rewind,
    artifactSha256: rewindDigest,
    artifactCid: cidV1FromSha256Hex(rewindDigest),
  }));

  await assert.rejects(
    store.load(previous),
    /staged signal batch report frontier rewinds latest finalized artifact/i,
  );
});

test("rejects staged mutation, corruption, and finalized-link mismatch", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const store = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  const artifact = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  await store.stage(artifact, cidV1FromSha256Hex(sha256Hex(artifact)), null);
  const stagePath = stagedPath(directory, 0);
  const parsed = JSON.parse(await readFile(stagePath, "utf8")) as Record<string, unknown>;
  parsed.artifactSha256 = `0x${"ff".repeat(32)}`;
  await writeFile(stagePath, canonicalJson(parsed));
  await assert.rejects(store.load(null), /malformed staged signal batch/i);

  await writeFile(stagePath, "{not-json");
  await assert.rejects(store.load(null), /malformed staged signal batch/i);

  const otherDirectory = await makeDirectory();
  const otherStore = new FileSignalBatchStageStore(otherDirectory, "0xabc", operatorPublicKey);
  await otherStore.stage(artifact, cidV1FromSha256Hex(sha256Hex(artifact)), null);
  assert.equal(await otherStore.load(previousArtifact()), null);
  assert.equal((await readFile(stagedPath(otherDirectory, 0), "utf8")).length > 0, true);
});

test("rejects an invalid operator attestation before the first stage write", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const store = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  const forged = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  forged.attestation.s = "0x1";

  await assert.rejects(
    store.stage(forged, cidV1FromSha256Hex(sha256Hex(forged)), null),
    /invalid staged signal batch attestation/i,
  );
  assert.equal(await store.load(null), null);
});

test("journals one normalized submitted transaction for the exact immutable stage", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const store = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  const artifact = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  const stage = await store.stage(
    artifact,
    cidV1FromSha256Hex(sha256Hex(artifact)),
    null,
  );

  const submitted = await store.recordSubmittedTransaction(stage, "0X000DD");
  assert.deepEqual(submitted, {
    version: "canary-submitted-signal-batch-v1",
    helperAddress: "0xabc",
    sequence: 0,
    artifactSha256: stage.artifactSha256,
    transactionHash: "0xdd",
  });
  assert.equal(await readFile(submittedPath(directory, 0), "utf8"), canonicalJson(submitted));
  assert.deepEqual(
    await new FileSignalBatchStageStore(
      directory,
      "0xabc",
      operatorPublicKey,
    ).loadSubmittedTransaction(stage),
    submitted,
  );

  await assert.rejects(
    store.recordSubmittedTransaction(stage, "0xee"),
    /different submitted signal batch transaction/i,
  );
  await assert.rejects(
    store.clearSubmittedTransaction(stage, "0xee"),
    /different submitted signal batch transaction/i,
  );
  await store.clearSubmittedTransaction(stage, "0xdd");
  assert.equal(await store.loadSubmittedTransaction(stage), null);
});

test("restart clears only an exact prior-sequence journal already finalized locally", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const store = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  const artifact = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  const stage = await store.stage(
    artifact,
    cidV1FromSha256Hex(sha256Hex(artifact)),
    null,
  );
  await store.recordSubmittedTransaction(stage, "0xdd");

  const restarted = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  await restarted.clearFinalizedSubmittedTransaction({
    artifact,
    transactionHash: "0xdd",
  });
  await assert.rejects(access(submittedPath(directory, 0)), { code: "ENOENT" });
  assert.equal(await readFile(stagedPath(directory, 0), "utf8"), canonicalJson(stage));

  await store.recordSubmittedTransaction(stage, "0xee");
  const journalPath = submittedPath(directory, 0);
  await assert.rejects(
    restarted.clearFinalizedSubmittedTransaction({
      artifact,
      transactionHash: "0xdd",
    }),
    /different finalized transaction/i,
  );
  assert.equal((await store.loadSubmittedTransaction(stage))?.transactionHash, "0xee");

  const differentFinalizedArtifact = signSignalBatch(
    assembleSignalBatch(state(), null, "2026-07-28T13:06:00.000Z", 2),
    OPERATOR_PRIVATE_KEY,
  );
  await assert.rejects(
    restarted.clearFinalizedSubmittedTransaction({
      artifact: differentFinalizedArtifact,
      transactionHash: "0xee",
    }),
    /different finalized batch/i,
  );
  assert.equal((await store.loadSubmittedTransaction(stage))?.transactionHash, "0xee");

  const corrupt = JSON.parse(await readFile(journalPath, "utf8")) as Record<string, unknown>;
  corrupt.artifactSha256 = `0x${"ff".repeat(32)}`;
  await writeFile(journalPath, canonicalJson(corrupt));
  await assert.rejects(
    restarted.clearFinalizedSubmittedTransaction({
      artifact,
      transactionHash: "0xee",
    }),
    /malformed submitted signal batch transaction/i,
  );
  assert.equal(await readFile(journalPath, "utf8"), canonicalJson(corrupt));
});

test("leaves a finalized prior-sequence stage harmless across the crash window", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const artifact = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  const digest = sha256Hex(artifact);
  const cid = cidV1FromSha256Hex(digest);
  const [high, low] = feltPairFromSha256Hex(digest);
  const stage = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  await stage.stage(artifact, cid, null);

  const finalized = new FileFinalizedBatchStore(directory, "0xabc", operatorPublicKey);
  await finalized.finalize({
    artifact,
    artifactSha256: digest,
    artifactCid: cid,
    transactionHash: "0xdd",
    event: {
      emitter: "0xabc",
      sequence: "0x0",
      reportCount: "0x2",
      batchSha256High: high,
      batchSha256Low: low,
      previousBatchSha256High: "0x0",
      previousBatchSha256Low: "0x0",
    },
  });

  const latest = await finalized.latest();
  assert.deepEqual(latest, artifact);
  const restarted = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  assert.equal(await restarted.load(latest), null);
  assert.equal(await readFile(stagedPath(directory, 0), "utf8"), canonicalJson(
    await stage.load(null),
  ));

  const next = signSignalBatch(
    assembleSignalBatch(state(), latest, "2026-07-28T18:01:00.000Z", 2),
    OPERATOR_PRIVATE_KEY,
  );
  const nextDigest = sha256Hex(next);
  const nextRecord = await restarted.stage(
    next,
    cidV1FromSha256Hex(nextDigest),
    latest,
  );
  assert.equal(nextRecord.artifact.batch.sequence, 1);
  assert.deepEqual((await readdir(path.join(directory, "batches", "staged"))).sort(), [
    "0.json",
    "1.json",
  ]);

  await assert.rejects(
    restarted.clearExact(0, `0x${"ff".repeat(32)}`),
    /different staged signal batch/i,
  );
  assert.deepEqual(await restarted.load(latest), nextRecord);
  await restarted.clearExact(0, digest);
  assert.deepEqual(await restarted.load(latest), nextRecord);
  assert.deepEqual(await readdir(path.join(directory, "batches", "staged")), ["1.json"]);
});

test("elects one immutable canonical winner when two seq1 candidates race", async () => {
  const directory = await makeDirectory();
  const operatorPublicKey = deriveOperatorAttestationPublicKey(OPERATOR_PRIVATE_KEY);
  const previous = signSignalBatch(
    assembleSignalBatch(state(), null, GENERATED_AT, 2),
    OPERATOR_PRIVATE_KEY,
  );
  const firstCandidate = signSignalBatch(
    assembleSignalBatch(state(), previous, "2026-07-28T18:01:00.000Z", 2),
    OPERATOR_PRIVATE_KEY,
  );
  const secondCandidate = signSignalBatch(
    assembleSignalBatch(state(), previous, "2026-07-28T18:02:00.000Z", 2),
    OPERATOR_PRIVATE_KEY,
  );
  const firstStore = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);
  const secondStore = new FileSignalBatchStageStore(directory, "0xabc", operatorPublicKey);

  let release!: () => void;
  const barrier = new Promise<void>((resolve) => { release = resolve; });
  const firstRun = (async () => {
    await barrier;
    return firstStore.stage(
      firstCandidate,
      cidV1FromSha256Hex(sha256Hex(firstCandidate)),
      previous,
    );
  })();
  const secondRun = (async () => {
    await barrier;
    return secondStore.stage(
      secondCandidate,
      cidV1FromSha256Hex(sha256Hex(secondCandidate)),
      previous,
    );
  })();
  release();

  const [firstResult, secondResult] = await Promise.all([firstRun, secondRun]);
  assert.deepEqual(firstResult, secondResult);
  assert.equal(
    [sha256Hex(firstCandidate), sha256Hex(secondCandidate)].includes(
      firstResult.artifactSha256,
    ),
    true,
  );
  assert.equal(await readFile(stagedPath(directory, 1), "utf8"), canonicalJson(firstResult));
  assert.deepEqual(await readdir(path.join(directory, "batches", "staged")), ["1.json"]);
});

test("normalizes Stark addresses and rejects out-of-field addresses or private scalars", () => {
  assert.equal(
    normalizeNonzeroStarkFieldElement("0X000ABC", "helper address"),
    "0xabc",
  );
  assert.equal(
    normalizeStarkCurvePrivateKey("0X000123", "operator private key"),
    "0x123",
  );
  assert.throws(
    () => normalizeNonzeroStarkFieldElement("0x0", "helper address"),
    /helper address/i,
  );
  assert.throws(
    () => normalizeNonzeroStarkFieldElement(
      "0x800000000000011000000000000000000000000000000000000000000000001",
      "helper address",
    ),
    /helper address/i,
  );
  assert.throws(
    () => normalizeStarkCurvePrivateKey("0x0", "operator private key"),
    /operator private key/i,
  );
  assert.throws(
    () => normalizeStarkCurvePrivateKey(
      `0x${ec.starkCurve.CURVE.n.toString(16)}`,
      "operator private key",
    ),
    /operator private key/i,
  );
});

test("selects only normal or one-ahead recovery and rejects divergence", () => {
  assert.equal(decideSignalBatchSequence(5, 5), "submit");
  assert.equal(decideSignalBatchSequence(6, 5), "recover");
  assert.throws(() => decideSignalBatchSequence(4, 5), /reconciliation/i);
  assert.throws(() => decideSignalBatchSequence(7, 5), /reconciliation/i);
});

test("builds exactly one anchor_batch call with the exact frontier-bound calldata", () => {
  const digest = `0x${"11".repeat(16)}${"22".repeat(16)}`;
  assert.deepEqual(buildSignalBatchAnchorCall("0X000ABC", 5, 7, digest), {
    contractAddress: "0xabc",
    entrypoint: "anchor_batch",
    calldata: [
      "0x5",
      "0x7",
      `0x${"11".repeat(16)}`,
      `0x${"22".repeat(16)}`,
    ],
  });
});
