import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { ec, hash, num, typedData as typedDataUtils, type TypedData } from "starknet";
import {
  buildReleasedReportArtifact,
  buildSignalBatch,
  signalBatchAttestationMessage,
} from "./availability";
import {
  canonicalBytes,
  sha256Hex,
  sha256HexBytes,
  starkMessageHash,
  walletVoteTypedData,
} from "./canonical";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "./cid";
import { rebuildVerifiedFeed } from "./rebuild";
import { CanaryService } from "../server/canary-service";
import { FileRepository } from "../server/file-repository";
import type { RebuildRpcSource } from "../../scripts/rebuild-feed";
import type {
  PublicReportPackage,
  PublicVoteRecord,
  ReleasedReportArtifact,
  SignalBatch,
  SignedSignalBatchArtifact,
  StarkSignature,
  Organization,
} from "./types";

const HELPER_ADDRESS = "0x444";
const AUTHOR_SECRET = "0x123456789";
const OPERATOR_SECRET = "0x987654321";
const AUTHOR_PUBLIC_KEY = ec.starkCurve.getStarkKey(AUTHOR_SECRET);
const OPERATOR_PUBLIC_KEY = ec.starkCurve.getStarkKey(OPERATOR_SECRET);

const publicPackage: PublicReportPackage = {
  title: "Released finding",
  summary: "A concise public summary",
  body: "The complete public report body.",
  evidence: [{ label: "Public record", url: "https://example.com/evidence" }],
};

function signature(messageHash: string, secret: string): StarkSignature {
  const signed = ec.starkCurve.sign(messageHash, secret);
  return { r: num.toHex(signed.r), s: num.toHex(signed.s) };
}

function releasedArtifact(
  overrides: Partial<Omit<ReleasedReportArtifact, "version" | "releaseSignature">> = {},
): ReleasedReportArtifact {
  const values = {
    postId: "post-1",
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0xabc123",
    authorPublicKey: AUTHOR_PUBLIC_KEY,
    publishedAt: "2026-07-28T13:00:00.000Z",
    confirmationKind: "chain" as const,
    publicPackage,
    ...overrides,
  };
  const releaseHash = starkMessageHash({
    action: "canary-public-release",
    version: 1,
    reportId: values.reportId,
    reportHash: values.reportHash,
    publicPackageHash: sha256Hex(values.publicPackage),
  });
  return buildReleasedReportArtifact({
    ...values,
    releaseSignature: signature(releaseHash, AUTHOR_SECRET),
  });
}

function reportEvent(
  artifact: ReleasedReportArtifact,
  blockNumber = 10,
  reportSequence = 0,
) {
  const digest = sha256Hex(artifact);
  const [artifactSha256High, artifactSha256Low] = feltPairFromSha256Hex(digest);
  return {
    emitter: "0x0444",
    blockNumber,
    transactionHash: "0x1",
    reportSequence: num.toHex(reportSequence),
    reportIdHash: num.toHex(hash.starknetKeccak(artifact.reportId)),
    artifactSha256High,
    artifactSha256Low,
    authorPublicKeyHash: num.toHex(hash.starknetKeccak(artifact.authorPublicKey)),
  };
}

function rebuildInput(
  artifact: ReleasedReportArtifact,
  bytes: Uint8Array = canonicalBytes(artifact),
) {
  return {
    helperAddress: HELPER_ADDRESS,
    operatorAttestationPublicKey: "0x123",
    reportEvents: [reportEvent(artifact)],
    batchEvents: [],
    sort: "hot" as const,
    fetchArtifactBytes: async (requestedCid: string) => {
      assert.equal(requestedCid, cidV1FromSha256Hex(sha256HexBytes(bytes)));
      return bytes;
    },
    verifyWalletVote: async () => {
      throw new Error("an empty batch chain must not verify votes");
    },
  };
}

function vote(overrides: Partial<PublicVoteRecord> = {}): PublicVoteRecord {
  return {
    postId: "post-1",
    direction: "up",
    intentId: "intent-1",
    walletAddress: "0x1",
    signature: ["0x11", "0x12"],
    chainId: "SN_SEPOLIA",
    updatedAt: "2026-07-28T13:01:00.000Z",
    ...overrides,
  };
}

function signedBatch(
  sequence: number,
  previous: SignedSignalBatchArtifact | null,
  overrides: Partial<Pick<SignalBatch, "votes" | "tipAggregates" | "generatedAt">> = {},
): SignedSignalBatchArtifact {
  const votes = overrides.votes ?? [vote()];
  const tipAggregates = overrides.tipAggregates ?? [
    { postId: "post-1", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
  ];
  const batch: SignalBatch = {
    ...buildSignalBatch({
      sequence,
      reportCount: 1,
      previousSignedArtifact: previous,
      generatedAt: `2026-07-28T13:0${sequence + 1}:00.000Z`,
      votes: [vote()],
      tipAggregates: [
        { postId: "post-1", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
      ],
    }),
    reportCount: tipAggregates.length,
    votes,
    tipAggregates,
    ...overrides,
  };
  return {
    version: "canary-signed-signal-batch-v1",
    batch,
    attestation: signature(signalBatchAttestationMessage(batch), OPERATOR_SECRET),
  };
}

function batchEvent(artifact: SignedSignalBatchArtifact, blockNumber = 10) {
  const [artifactSha256High, artifactSha256Low] = feltPairFromSha256Hex(sha256Hex(artifact))
    .map((value) => num.toHex(BigInt(value))) as [string, string];
  const previous = artifact.batch.previousBatchSha256 ?? `0x${"0".repeat(64)}`;
  const [previousBatchSha256High, previousBatchSha256Low] = feltPairFromSha256Hex(previous)
    .map((value) => num.toHex(BigInt(value))) as [string, string];
  return {
    emitter: HELPER_ADDRESS,
    blockNumber,
    sequence: num.toHex(artifact.batch.sequence),
    reportCount: num.toHex(artifact.batch.reportCount),
    artifactSha256High,
    artifactSha256Low,
    previousBatchSha256High,
    previousBatchSha256Low,
  };
}

function artifactStore(...artifacts: unknown[]): Map<string, Uint8Array> {
  return new Map(artifacts.map((artifact) => [
    cidV1FromSha256Hex(sha256Hex(artifact)),
    canonicalBytes(artifact),
  ]));
}

test("rebuilds one event-verified report with empty finalized signals", async () => {
  const artifact = releasedArtifact();
  const posts = await rebuildVerifiedFeed(rebuildInput(artifact));

  assert.deepEqual(posts, [
    {
      id: "post-1",
      reportId: "report-1",
      organizationId: "org-1",
      publicPackage,
      publishedAt: "2026-07-28T13:00:00.000Z",
      confirmationKind: "chain",
      upvotes: 0,
      downvotes: 0,
      netVotes: 0,
      supportScore: 0,
      hotScore: 14471.4577111,
      tipsOpen: true,
      publicationStatus: "anchored",
      releasedArtifactCid: cidV1FromSha256Hex(sha256Hex(artifact)),
      anchor: {
        transactionHash: "0x1",
        replication: "replicated",
        verification: "anchored",
      },
    },
  ]);
});

test("rejects duplicate normalized report publication keys before fetching", async () => {
  const artifact = releasedArtifact();
  const collidingPublication = releasedArtifact({
    postId: "post-2",
    reportId: "different-raw-report-id",
    reportHash: "0xdef456",
  });
  const event = reportEvent(artifact);
  let fetches = 0;

  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(artifact),
      reportEvents: [
        event,
        {
          ...reportEvent(collidingPublication),
          emitter: 0x444n,
          reportIdHash: event.reportIdHash,
        },
      ],
      fetchArtifactBytes: async () => {
        fetches += 1;
        return canonicalBytes(artifact);
      },
    }),
    (error: unknown) => {
      assert.equal((error as { code?: string }).code, "DUPLICATE_REPORT_PUBLICATION");
      assert.match((error as Error).message, /DUPLICATE_REPORT_PUBLICATION/);
      return true;
    },
  );
  assert.equal(fetches, 0);
});

test("rejects a report event emitted by another helper", async () => {
  const artifact = releasedArtifact();
  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(artifact),
      reportEvents: [{ ...reportEvent(artifact), emitter: "0x445" }],
    }),
    /REPORT_EVENT_HELPER_MISMATCH/,
  );
});

test("rejects report bytes whose event digest does not match", async () => {
  const artifact = releasedArtifact();
  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(artifact),
      fetchArtifactBytes: async () => canonicalBytes({ ...artifact, postId: "swapped" }),
    }),
    /REPORT_ARTIFACT_DIGEST_MISMATCH/,
  );
});

test("rejects noncanonical report artifact bytes", async () => {
  const artifact = releasedArtifact();
  const bytes = new TextEncoder().encode(`${JSON.stringify(artifact)}\n`);
  const [artifactSha256High, artifactSha256Low] = feltPairFromSha256Hex(
    sha256HexBytes(bytes),
  );
  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(artifact, bytes),
      reportEvents: [{
        ...reportEvent(artifact),
        artifactSha256High,
        artifactSha256Low,
      }],
    }),
    /NONCANONICAL_REPORT_ARTIFACT/,
  );
});

test("rejects substituted report ID and author key bindings", async () => {
  const artifact = releasedArtifact();
  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(artifact),
      reportEvents: [{ ...reportEvent(artifact), reportIdHash: "0x999" }],
    }),
    /REPORT_ID_HASH_MISMATCH/,
  );
  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(artifact),
      reportEvents: [{ ...reportEvent(artifact), authorPublicKeyHash: "0x999" }],
    }),
    /AUTHOR_PUBLIC_KEY_HASH_MISMATCH/,
  );
});

test("rejects demo reports and invalid author release signatures", async () => {
  const artifact = releasedArtifact();
  const demo = { ...artifact, confirmationKind: "demo" as const };
  await assert.rejects(rebuildVerifiedFeed(rebuildInput(demo)), /REPORT_NOT_CHAIN_CONFIRMED/);

  const invalid = {
    ...artifact,
    releaseSignature: { ...artifact.releaseSignature, r: "0x1" },
  };
  await assert.rejects(
    rebuildVerifiedFeed(rebuildInput(invalid)),
    /INVALID_AUTHOR_RELEASE_SIGNATURE/,
  );
});

test("rejects duplicate post IDs across distinct report publications", async () => {
  const first = releasedArtifact();
  const secondBase = { ...first, reportId: "report-2", reportHash: "0xdef456" };
  const releaseHash = starkMessageHash({
    action: "canary-public-release",
    version: 1,
    reportId: secondBase.reportId,
    reportHash: secondBase.reportHash,
    publicPackageHash: sha256Hex(secondBase.publicPackage),
  });
  const second = {
    ...secondBase,
    releaseSignature: signature(releaseHash, AUTHOR_SECRET),
  };
  const artifacts = new Map([
    [cidV1FromSha256Hex(sha256Hex(first)), canonicalBytes(first)],
    [cidV1FromSha256Hex(sha256Hex(second)), canonicalBytes(second)],
  ]);

  await assert.rejects(
    rebuildVerifiedFeed({
      ...rebuildInput(first),
      reportEvents: [reportEvent(first, 10, 0), reportEvent(second, 10, 1)],
      fetchArtifactBytes: async (cid) => artifacts.get(cid) ?? new Uint8Array(),
    }),
    /DUPLICATE_POST_ID/,
  );
});

test("uses only the latest verified snapshot and defaults only a provably newer report", async () => {
  const firstReport = releasedArtifact();
  const newerReport = releasedArtifact({
    postId: "post-2",
    reportId: "report-2",
    reportHash: "0xdef456",
    publishedAt: "2026-07-28T13:05:00.000Z",
  });
  const firstBatch = signedBatch(0, null);
  const latestBatch = signedBatch(1, firstBatch, {
    votes: [
      vote({ intentId: "latest-up", walletAddress: "0x01" }),
      vote({
        direction: "down",
        intentId: "latest-down",
        walletAddress: "0x2",
        signature: ["0x21", "0x22"],
      }),
    ],
    tipAggregates: [
      { postId: "post-1", tipBoost: 2.5, walletTipPoints: [1, 2], tipsOpen: false },
    ],
  });
  const artifacts = artifactStore(firstReport, newerReport, firstBatch, latestBatch);
  const verifiedIntentIds: string[] = [];

  const posts = await rebuildVerifiedFeed({
    helperAddress: HELPER_ADDRESS,
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    reportEvents: [reportEvent(newerReport, 12, 1), reportEvent(firstReport, 9, 0)],
    batchEvents: [batchEvent(latestBatch, 11), batchEvent(firstBatch, 10)],
    sort: "new",
    fetchArtifactBytes: async (cid) => artifacts.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async (candidate, typedData) => {
      assert.deepEqual(typedData, walletVoteTypedData({
        postId: candidate.postId,
        direction: candidate.direction,
        intentId: candidate.intentId,
        chainId: candidate.chainId,
      }));
      verifiedIntentIds.push(candidate.intentId);
      return true;
    },
  });

  assert.deepEqual(verifiedIntentIds.sort(), ["intent-1", "latest-down", "latest-up"]);
  assert.deepEqual(posts.map((post) => ({
    id: post.id,
    upvotes: post.upvotes,
    downvotes: post.downvotes,
    netVotes: post.netVotes,
    supportScore: post.supportScore,
    tipsOpen: post.tipsOpen,
  })), [
    { id: "post-2", upvotes: 0, downvotes: 0, netVotes: 0, supportScore: 0, tipsOpen: true },
    { id: "post-1", upvotes: 1, downvotes: 1, netVotes: 0, supportScore: 2.5, tipsOpen: false },
  ]);
});

test("delayed POST persistence preserves service and rebuild parity outside a zero frontier", async () => {
  const report = releasedArtifact();
  const incomplete = signedBatch(0, null, { votes: [], tipAggregates: [] });
  const store = artifactStore(report, incomplete);
  let rebuilt: Awaited<ReturnType<typeof rebuildVerifiedFeed>> = [];

  for (const [label, reportBlock] of [
    ["older report", 9],
    ["same-block report", 10],
  ] as const) {
    const posts = await rebuildVerifiedFeed({
      ...rebuildInput(report),
      operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
      reportEvents: [reportEvent(report, reportBlock)],
      batchEvents: [batchEvent(incomplete, 10)],
      fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
      verifyWalletVote: async () => true,
    });
    assert.deepEqual(posts.map(({ id, upvotes, downvotes, supportScore, tipsOpen }) => ({
      id,
      upvotes,
      downvotes,
      supportScore,
      tipsOpen,
    })), [{
      id: "post-1",
      upvotes: 0,
      downvotes: 0,
      supportScore: 0,
      tipsOpen: true,
    }], label);
    rebuilt = posts;
  }

  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-delayed-post-"));
  try {
    const organization: Organization = {
      id: "org-1",
      name: "Organization",
      slug: "org",
      encryptionPublicKey: "0x123",
      rewardTokenAddress: "0x555",
      rewardTokenSymbol: "TST",
      minimumTip: "100",
      active: true,
      createdAt: "2026-07-28T00:00:00.000Z",
    };
    const repository = new FileRepository(path.join(directory, "state.json"), organization);
    await repository.transaction((state) => {
      state.posts.push({
        id: report.postId,
        reportId: report.reportId,
        organizationId: report.organizationId,
        publicPackage: report.publicPackage,
        publicPackageCid: "unused",
        publishedAt: report.publishedAt,
        confirmationKind: report.confirmationKind,
        payoutState: "open",
        releaseArtifact: report,
        releaseArtifactCid: cidV1FromSha256Hex(sha256Hex(report)),
        releaseArtifactSha256: sha256Hex(report),
        releaseArtifactReplication: "replicated",
        anchorTransactionHash: "0x1",
        anchorReportSequence: 0,
        publicationStatus: "anchored",
      });
    });
    const service = new CanaryService({
      repository,
      contentStore: {
        async putEncryptedEnvelope() { return { cid: "unused" }; },
        async putPublicArtifact() { return { cid: "unused" }; },
      },
      commitmentVerifier: {
        async verify() { return { kind: "chain", status: "confirmed" }; },
      },
      reconciler: {
        async reconcile() {
          return { kind: "chain", transactionStatus: "confirmed", reconciled: true };
        },
      },
      walletVoteVerifier: {
        async verify() { return { kind: "chain", valid: true }; },
      },
      serverSecret: "test-secret-with-at-least-thirty-two-characters",
      chainId: "SN_SEPOLIA",
      commitmentConfig: {
        chainId: "SN_SEPOLIA",
        helperAddress: HELPER_ADDRESS,
        tokenAddress: "0x555",
        amount: "0x1",
      },
      availabilityConfig: { mode: "real", publicationHelperAddress: HELPER_ADDRESS },
      publicationAnchorVerifier: {
        async verifyReportPublished() { return { status: "accepted", reportSequence: 0 }; },
      },
      finalizedSignalReader: { async latest() { return incomplete; } },
    });
    assert.deepEqual(await service.listFeed("new"), rebuilt);
  } finally {
    await rm(directory, { recursive: true });
  }
});

test("rejects malformed block provenance and reversed batch chronology", async () => {
  const report = releasedArtifact();
  const genesis = signedBatch(0, null);
  const second = signedBatch(1, genesis);
  const store = artifactStore(report, genesis, second);
  const base = {
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    fetchArtifactBytes: async (cid: string) => store.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async () => true,
  };

  for (const blockNumber of [-1, -0, 1.5, Number.MAX_SAFE_INTEGER + 1, "0xa"] as const) {
    await assert.rejects(rebuildVerifiedFeed({
      ...base,
      reportEvents: [{
        ...reportEvent(report),
        blockNumber: blockNumber as unknown as number,
      }],
    }), /INVALID_BLOCK_NUMBER/);
    await assert.rejects(rebuildVerifiedFeed({
      ...base,
      batchEvents: [{
        ...batchEvent(genesis),
        blockNumber: blockNumber as unknown as number,
      }],
    }), /INVALID_BLOCK_NUMBER/);
  }

  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [batchEvent(genesis, 11), batchEvent(second, 10)],
  }), /BATCH_BLOCK_CHRONOLOGY/);
});

test("rejects report-sequence gaps, duplicates, and block rewinds", async () => {
  const first = releasedArtifact();
  const second = releasedArtifact({
    postId: "post-2",
    reportId: "report-2",
    reportHash: "0xdef456",
  });
  const store = artifactStore(first, second);
  const base = {
    ...rebuildInput(first),
    fetchArtifactBytes: async (cid: string) => store.get(cid) ?? new Uint8Array(),
  };

  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    reportEvents: [reportEvent(first, 10, 1)],
  }), /REPORT_SEQUENCE_GAP/);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    reportEvents: [reportEvent(first, 10, 0), reportEvent(second, 10, 0)],
  }), /DUPLICATE_REPORT_SEQUENCE/);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    reportEvents: [reportEvent(first, 11, 0), reportEvent(second, 10, 1)],
  }), /REPORT_BLOCK_CHRONOLOGY/);
});

test("rejects invalid batch frontiers and permits a same-block included report", async () => {
  const first = releasedArtifact();
  const second = releasedArtifact({ postId: "post-2", reportId: "report-2" });
  const countOne = signedBatch(0, null);
  let store = artifactStore(first, countOne);
  const base = {
    ...rebuildInput(first),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    fetchArtifactBytes: async (cid: string) => store.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async () => true,
  };

  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [{ ...batchEvent(countOne), reportCount: "0x0" }],
  }), /BATCH_ARTIFACT_REPORT_FRONTIER_MISMATCH/);

  const rewind = signedBatch(1, countOne, { votes: [], tipAggregates: [] });
  store = artifactStore(first, countOne, rewind);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [batchEvent(countOne), batchEvent(rewind, 11)],
  }), /BATCH_REPORT_FRONTIER_REWIND/);

  const countTwo = signedBatch(0, null, {
    tipAggregates: [
      { postId: "post-1", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
      { postId: "post-1", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
    ],
  });
  store = artifactStore(first, countTwo);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [batchEvent(countTwo)],
  }), /BATCH_REPORT_FRONTIER_OUT_OF_RANGE/);

  store = artifactStore(first, countOne);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    reportEvents: [reportEvent(first, 11, 0)],
    batchEvents: [batchEvent(countOne, 10)],
  }), /BATCH_REPORT_FRONTIER_FROM_FUTURE/);

  const sameBlock = await rebuildVerifiedFeed({
    ...base,
    reportEvents: [reportEvent(first, 10, 0)],
    batchEvents: [batchEvent(countOne, 10)],
  });
  assert.equal(sameBlock[0].upvotes, 1);

  const outsideVote = signedBatch(0, null, { votes: [vote()], tipAggregates: [] });
  store = artifactStore(first, outsideVote);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [batchEvent(outsideVote)],
  }), /VOTE_OUTSIDE_REPORT_FRONTIER/);

  const outsideTip = signedBatch(0, null, {
    votes: [],
    tipAggregates: [
      { postId: "post-2", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
    ],
  });
  store = artifactStore(first, second, outsideTip);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    reportEvents: [reportEvent(first, 10, 0), reportEvent(second, 10, 1)],
    batchEvents: [batchEvent(outsideTip, 10)],
  }), /TIP_AGGREGATE_OUTSIDE_REPORT_FRONTIER/);
});

test("preserves service parity and code-unit tie-breaks at a valid same-block boundary", async () => {
  const firstReport = releasedArtifact({
    postId: "post_A",
  });
  const secondReport = releasedArtifact({
    postId: "post-1",
    reportId: "report-2",
    reportHash: "0xdef456",
  });
  const thirdReport = releasedArtifact({
    postId: "post-a",
    reportId: "report-3",
    reportHash: "0x987654",
  });
  const finalized = signedBatch(0, null, {
    votes: [
      vote({ postId: "post_A", intentId: "tie-uppercase", walletAddress: "0x1" }),
      vote({
        postId: "post-1",
        intentId: "tie-punctuation",
        walletAddress: "0x2",
        signature: ["0x21", "0x22"],
      }),
      vote({
        postId: "post-a",
        intentId: "tie-lowercase",
        walletAddress: "0x3",
        signature: ["0x31", "0x32"],
      }),
    ],
    tipAggregates: ["post_A", "post-1", "post-a"].map((postId) => ({
      postId,
      tipBoost: 1.25,
      walletTipPoints: [1],
      tipsOpen: false,
    })),
  });
  const reports = [firstReport, secondReport, thirdReport];
  const store = artifactStore(...reports, finalized);
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-rebuild-"));
  try {
    const organization: Organization = {
      id: "org-1",
      name: "Not part of the rebuild DTO",
      slug: "not-used",
      encryptionPublicKey: "0x123",
      rewardTokenAddress: "0x555",
      rewardTokenSymbol: "TST",
      minimumTip: "100",
      active: true,
      createdAt: "2026-07-28T00:00:00.000Z",
    };
    const repository = new FileRepository(path.join(directory, "state.json"), organization);
    await repository.transaction((state) => {
      state.posts.push(...reports.map((artifact, reportSequence) => ({
        id: artifact.postId,
        reportId: artifact.reportId,
        organizationId: artifact.organizationId,
        publicPackage: artifact.publicPackage,
        publicPackageCid: "unused",
        publishedAt: artifact.publishedAt,
        confirmationKind: artifact.confirmationKind,
        payoutState: "open" as const,
        releaseArtifact: artifact,
        releaseArtifactCid: cidV1FromSha256Hex(sha256Hex(artifact)),
        releaseArtifactSha256: sha256Hex(artifact),
        releaseArtifactReplication: "replicated" as const,
        anchorTransactionHash: "0x1",
        anchorReportSequence: reportSequence,
        publicationStatus: "anchored" as const,
      })));
      state.votes.push({
        postId: "post-a",
        walletId: "newer-repository-vote",
        direction: "up",
        intentHash: "ignored",
        verificationKind: "chain",
        updatedAt: "2026-07-28T13:06:00.000Z",
      });
    });
    const service = new CanaryService({
      repository,
      contentStore: {
        async putEncryptedEnvelope() { return { cid: "unused" }; },
        async putPublicArtifact() { return { cid: "unused" }; },
      },
      commitmentVerifier: {
        async verify() { return { kind: "chain", status: "confirmed" }; },
      },
      reconciler: {
        async reconcile() {
          return { kind: "chain", transactionStatus: "confirmed", reconciled: true };
        },
      },
      walletVoteVerifier: {
        async verify() { return { kind: "chain", valid: true }; },
      },
      serverSecret: "test-secret-with-at-least-thirty-two-characters",
      chainId: "SN_SEPOLIA",
      commitmentConfig: {
        chainId: "SN_SEPOLIA",
        helperAddress: HELPER_ADDRESS,
        tokenAddress: "0x555",
        amount: "0x1",
      },
      availabilityConfig: { mode: "real", publicationHelperAddress: HELPER_ADDRESS },
      publicationAnchorVerifier: {
        async verifyReportPublished() { return { status: "accepted", reportSequence: 0 }; },
      },
      finalizedSignalReader: { async latest() { return finalized; } },
    });
    const expectedIds = ["post-1", "post-a", "post_A"];
    for (const sort of ["hot", "new"] as const) {
      const rebuilt = await rebuildVerifiedFeed({
        helperAddress: HELPER_ADDRESS,
        operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
        reportEvents: [
          reportEvent(thirdReport, 10, 2),
          reportEvent(firstReport, 10, 0),
          reportEvent(secondReport, 10, 1),
        ],
        batchEvents: [batchEvent(finalized)],
        sort,
        fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
        verifyWalletVote: async () => true,
      });
      const served = await service.listFeed(sort);
      assert.deepEqual(rebuilt.map((post) => post.id), expectedIds);
      assert.deepEqual(served.map((post) => post.id), expectedIds);
      assert.deepEqual(rebuilt.map((post) => [
        post.id,
        post.upvotes,
        post.downvotes,
        post.netVotes,
        post.supportScore,
        post.tipsOpen,
      ]), [
        ["post-1", 1, 0, 1, 2.25, false],
        ["post-a", 1, 0, 1, 2.25, false],
        ["post_A", 1, 0, 1, 2.25, false],
      ]);
      assert.deepEqual(rebuilt, served);
    }
  } finally {
    await rm(directory, { recursive: true });
  }
});

test("rejects noncanonical batch bytes and raw digest mismatches", async () => {
  const report = releasedArtifact();
  const batch = signedBatch(0, null);
  const noncanonical = new TextEncoder().encode(`${JSON.stringify(batch)}\n`);
  const [artifactSha256High, artifactSha256Low] = feltPairFromSha256Hex(
    sha256HexBytes(noncanonical),
  ).map((value) => num.toHex(BigInt(value))) as [string, string];
  const reports = artifactStore(report);

  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [{ ...batchEvent(batch), artifactSha256High, artifactSha256Low }],
    fetchArtifactBytes: async (cid) =>
      cid === cidV1FromSha256Hex(sha256HexBytes(noncanonical))
        ? noncanonical
        : reports.get(cid) ?? new Uint8Array(),
  }), /NONCANONICAL_BATCH_ARTIFACT/);

  const all = artifactStore(report, batch);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [batchEvent(batch)],
    fetchArtifactBytes: async (cid) => {
      const bytes = all.get(cid) ?? new Uint8Array();
      return cid === cidV1FromSha256Hex(sha256Hex(batch))
        ? canonicalBytes({ ...batch, version: "substituted" })
        : bytes;
    },
  }), /BATCH_ARTIFACT_DIGEST_MISMATCH/);
});

test("rejects batch sequence gaps and duplicate rewrites", async () => {
  const report = releasedArtifact();
  const genesis = signedBatch(0, null);
  const second = signedBatch(1, genesis);
  const store = artifactStore(report, genesis, second);
  const base = {
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    fetchArtifactBytes: async (cid: string) => store.get(cid) ?? new Uint8Array(),
  };

  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [{ ...batchEvent(second), sequence: "0x2" }],
  }), /BATCH_SEQUENCE_GAP/);
  await assert.rejects(rebuildVerifiedFeed({
    ...base,
    batchEvents: [batchEvent(genesis), { ...batchEvent(second), sequence: "0x0" }],
  }), /DUPLICATE_BATCH_SEQUENCE/);
});

test("rejects noncanonical batch-event numeric encodings", async () => {
  const report = releasedArtifact();
  const batch = signedBatch(0, null);
  const store = artifactStore(report, batch);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [{ ...batchEvent(batch), sequence: "0x00" }],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async () => true,
  }), /NONCANONICAL_BATCH_NUMERIC_INPUT/);
});

test("rejects artifact and event previous-digest mismatches", async () => {
  const report = releasedArtifact();
  const genesis = signedBatch(0, null);
  const badBatchBody = {
    ...buildSignalBatch({
      sequence: 1,
      reportCount: 1,
      previousSignedArtifact: genesis,
      generatedAt: "2026-07-28T13:02:00.000Z",
      votes: [vote()],
      tipAggregates: [
        { postId: "post-1", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
      ],
    }),
    previousBatchSha256: `0x${"1".repeat(64)}`,
  };
  const badPointer: SignedSignalBatchArtifact = {
    version: "canary-signed-signal-batch-v1",
    batch: badBatchBody,
    attestation: signature(signalBatchAttestationMessage(badBatchBody), OPERATOR_SECRET),
  };
  let store = artifactStore(report, genesis, badPointer);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [batchEvent(genesis), batchEvent(badPointer)],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
  }), /BATCH_ARTIFACT_PREVIOUS_MISMATCH/);

  const validSecond = signedBatch(1, genesis);
  store = artifactStore(report, genesis, validSecond);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [
      batchEvent(genesis),
      { ...batchEvent(validSecond), previousBatchSha256Low: "0x123" },
    ],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
  }), /BATCH_EVENT_PREVIOUS_MISMATCH/);
});

test("rejects invalid operator attestations and wallet vote signatures", async () => {
  const report = releasedArtifact();
  const valid = signedBatch(0, null);
  const invalidAttestation = {
    ...valid,
    attestation: { ...valid.attestation, r: "0x1" },
  };
  let store = artifactStore(report, invalidAttestation);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [batchEvent(invalidAttestation)],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
  }), /INVALID_SIGNED_BATCH_CHAIN/);

  store = artifactStore(report, valid);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [batchEvent(valid)],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async () => false,
  }), /INVALID_WALLET_VOTE_SIGNATURE/);
});

test("rejects unknown votes, duplicate normalized voters, and unknown tip rows", async () => {
  const report = releasedArtifact();
  const cases: Array<[string, SignedSignalBatchArtifact, RegExp]> = [
    ["unknown vote", signedBatch(0, null, { votes: [vote({ postId: "missing" })] }), /UNKNOWN_VOTE_POST/],
    [
      "duplicate voter",
      signedBatch(0, null, {
        votes: [vote({ walletAddress: "0x1" }), vote({ intentId: "intent-2", walletAddress: "0x01" })],
      }),
      /DUPLICATE_VOTER_POST_STATE/,
    ],
    [
      "unknown tip",
      signedBatch(0, null, {
        tipAggregates: [{ postId: "missing", tipBoost: 1, walletTipPoints: [1], tipsOpen: true }],
      }),
      /UNKNOWN_TIP_AGGREGATE_POST/,
    ],
    [
      "duplicate tip",
      signedBatch(0, null, {
        tipAggregates: [
          { postId: "post-1", tipBoost: 1, walletTipPoints: [1], tipsOpen: true },
          { postId: "post-1", tipBoost: 2, walletTipPoints: [2], tipsOpen: false },
        ],
      }),
      /DUPLICATE_TIP_AGGREGATE_POST/,
    ],
  ];
  for (const [label, batch, expected] of cases) {
    const secondReport = releasedArtifact({ postId: "post-2", reportId: "report-2" });
    const reports = label === "duplicate tip" ? [
      reportEvent(report, 10, 0),
      reportEvent(secondReport, 10, 1),
    ] : [reportEvent(report)];
    const store = artifactStore(report, secondReport, batch);
    await assert.rejects(rebuildVerifiedFeed({
      ...rebuildInput(report),
      operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
      reportEvents: reports,
      batchEvents: [batchEvent(batch)],
      fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
      verifyWalletVote: async () => true,
    }), expected, label);
  }
});

test("rejects missing and mutated persisted vote chain IDs", async () => {
  const report = releasedArtifact();
  const missingChain = signedBatch(0, null, {
    votes: [{ ...vote(), chainId: undefined } as unknown as PublicVoteRecord],
  });
  let store = artifactStore(report, missingChain);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [batchEvent(missingChain)],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async () => true,
  }), /INVALID_BATCH_ARTIFACT_SHAPE/);

  const mutated = signedBatch(0, null, { votes: [vote({ chainId: "SN_MAIN" })] });
  store = artifactStore(report, mutated);
  await assert.rejects(rebuildVerifiedFeed({
    ...rebuildInput(report),
    operatorAttestationPublicKey: OPERATOR_PUBLIC_KEY,
    batchEvents: [batchEvent(mutated)],
    fetchArtifactBytes: async (cid) => store.get(cid) ?? new Uint8Array(),
    verifyWalletVote: async (_candidate, typedData) => typedData.domain.chainId === "SN_SEPOLIA",
  }), /INVALID_WALLET_VOTE_SIGNATURE/);
});

test("parses strict rebuild CLI arguments with documented defaults", async () => {
  const { parseRebuildFeedArgs } = await import("../../scripts/rebuild-feed");
  assert.deepEqual(parseRebuildFeedArgs([
    "--rpc-url", "https://rpc.example",
    "--helper-address", "0x0444",
  ]), {
    rpcUrl: "https://rpc.example/",
    helperAddress: "0x444",
    ipfsGateway: "https://ipfs.io/",
    out: "feed.json",
  });
  for (const [label, argv] of [
    ["missing rpc", ["--helper-address", "0x444"]],
    ["missing helper", ["--rpc-url", "https://rpc.example"]],
    ["unknown flag", ["--rpc-url", "https://rpc.example", "--helper-address", "0x444", "--wat"]],
    ["bad protocol", ["--rpc-url", "file:///tmp/rpc", "--helper-address", "0x444"]],
  ] as const) {
    assert.throws(() => parseRebuildFeedArgs(argv), label);
  }
});

test("paginates exact helper event streams and rejects malformed RPC pages", async () => {
  const { collectRebuildChainData } = await import("../../scripts/rebuild-feed");
  const report = releasedArtifact();
  const batch = signedBatch(0, null);
  const reportSelector = num.toHex(hash.getSelectorFromName("ReportPublished"));
  const batchSelector = num.toHex(hash.getSelectorFromName("BatchAnchored"));
  const reportValue = reportEvent(report);
  const batchValue = batchEvent(batch);
  const calls: Array<Record<string, unknown>> = [];
  const source: RebuildRpcSource = {
    async getEvents(filter) {
      calls.push(filter as unknown as Record<string, unknown>);
      const selector = (filter.keys as string[][])[0][0];
      const token = filter.continuation_token;
      if (selector === reportSelector && token === undefined) {
        return { events: [], continuation_token: "report-page-2" };
      }
      if (selector === reportSelector) {
        return {
          events: [{
            from_address: HELPER_ADDRESS,
            block_number: 12,
            transaction_hash: "0xabc",
            keys: [reportSelector, reportValue.reportSequence, reportValue.reportIdHash],
            data: [
              reportValue.artifactSha256High,
              reportValue.artifactSha256Low,
              reportValue.authorPublicKeyHash,
            ],
          }],
        };
      }
      return {
        events: [{
          from_address: HELPER_ADDRESS,
          block_number: 11,
          keys: [batchSelector, num.toHex(batchValue.sequence)],
          data: [
            batchValue.reportCount,
            batchValue.artifactSha256High,
            batchValue.artifactSha256Low,
            batchValue.previousBatchSha256High,
            batchValue.previousBatchSha256Low,
          ],
        }],
      };
    },
    async callContract(call) {
      assert.deepEqual(call, {
        contractAddress: "0x444",
        entrypoint: "get_operator_attestation_public_key",
        calldata: [],
      });
      return [OPERATOR_PUBLIC_KEY];
    },
  };
  const collected = await collectRebuildChainData(source, "0x444");
  assert.equal(collected.operatorAttestationPublicKey, OPERATOR_PUBLIC_KEY);
  assert.equal(collected.reportEvents.length, 1);
  assert.equal(collected.reportEvents[0].transactionHash, "0xabc");
  assert.equal(collected.reportEvents[0].blockNumber, 12);
  assert.equal(collected.batchEvents.length, 1);
  assert.equal(collected.batchEvents[0].blockNumber, 11);
  assert.equal(calls.length, 3);
  for (const call of calls) {
    assert.deepEqual(call.from_block, { block_number: 0 });
    assert.equal(call.to_block, "latest");
    assert.equal(call.address, "0x444");
    assert.equal(call.chunk_size, 100);
  }

  await assert.rejects(collectRebuildChainData({
    async getEvents() { return { events: "not-an-array" }; },
    async callContract() { return [OPERATOR_PUBLIC_KEY]; },
  }, "0x444"), /MALFORMED_RPC_EVENT_PAGE/);
  await assert.rejects(collectRebuildChainData({
    async getEvents() { return { events: [], continuation_token: "cycle" }; },
    async callContract() { return [OPERATOR_PUBLIC_KEY]; },
  }, "0x444"), /RPC_CONTINUATION_TOKEN_CYCLE/);
  // RPC FELT grammar allows uppercase and zero-padded hex; both must normalize
  // to the same collected chain data as canonical encodings.
  const mangledFelt = (felt: string) => `0x0${felt.slice(2).toUpperCase()}`;
  const mangled = await collectRebuildChainData({
    async getEvents(filter) {
      return (filter.keys as string[][])[0][0] === reportSelector
        ? {
            events: [{
              from_address: mangledFelt(HELPER_ADDRESS),
              block_number: 12,
              transaction_hash: "0x0ABC",
              keys: [
                mangledFelt(reportSelector),
                reportValue.reportSequence,
                mangledFelt(reportValue.reportIdHash),
              ],
              data: [
                mangledFelt(reportValue.artifactSha256High),
                mangledFelt(reportValue.artifactSha256Low),
                mangledFelt(reportValue.authorPublicKeyHash),
              ],
            }],
          }
        : { events: [] };
    },
    async callContract() { return [OPERATOR_PUBLIC_KEY]; },
  }, "0x444");
  assert.equal(mangled.reportEvents.length, 1);
  assert.deepEqual(mangled.reportEvents[0], {
    emitter: "0x444",
    reportSequence: collected.reportEvents[0].reportSequence,
    reportIdHash: reportValue.reportIdHash,
    artifactSha256High: reportValue.artifactSha256High,
    artifactSha256Low: reportValue.artifactSha256Low,
    authorPublicKeyHash: reportValue.authorPublicKeyHash,
    transactionHash: "0xabc",
    blockNumber: 12,
  });

  for (const blockNumber of [
    undefined,
    -1,
    -0,
    1.5,
    Number.MAX_SAFE_INTEGER + 1,
    "10",
  ] as const) {
    await assert.rejects(collectRebuildChainData({
      async getEvents(filter) {
        return filter.keys[0][0] === reportSelector
          ? { events: [] }
          : {
              events: [{
                from_address: HELPER_ADDRESS,
                ...(blockNumber === undefined ? {} : { block_number: blockNumber }),
                keys: [batchSelector, "0x0"],
                data: ["0x1", "0x2", "0x0", "0x0"],
              }],
            };
      },
      async callContract() { return [OPERATOR_PUBLIC_KEY]; },
    }, "0x444"), /INVALID_RPC_EVENT_BLOCK_NUMBER/);
  }
});

test("rejects failed or malformed IPFS gateway responses", async () => {
  const { fetchArtifactFromGateway } = await import("../../scripts/rebuild-feed");
  await assert.rejects(fetchArtifactFromGateway(
    "https://ipfs.example/",
    "bafk-test",
    async () => new Response("unavailable", { status: 503 }),
  ), /IPFS_FETCH_FAILED.*503/);
  await assert.rejects(fetchArtifactFromGateway(
    "https://ipfs.example/",
    "bafk-test",
    async () => ({ ok: true, status: 200 }) as Response,
  ), /MALFORMED_IPFS_RESPONSE/);
});

test("writes only after exact RPC wallet verification succeeds", async () => {
  const { runRebuildFeed } = await import("../../scripts/rebuild-feed");
  const report = releasedArtifact();
  const batch = signedBatch(0, null);
  const reportSelector = num.toHex(hash.getSelectorFromName("ReportPublished"));
  const batchSelector = num.toHex(hash.getSelectorFromName("BatchAnchored"));
  const reportValue = reportEvent(report);
  const batchValue = batchEvent(batch);
  const store = artifactStore(report, batch);
  const expectedTypedData = walletVoteTypedData({
    postId: "post-1",
    direction: "up",
    intentId: "intent-1",
    chainId: "SN_SEPOLIA",
  });
  const expectedMessageHash = typedDataUtils.getMessageHash(
    expectedTypedData as unknown as TypedData,
    "0x1",
  );
  let walletCalls = 0;
  const source = (verdict: string[]): RebuildRpcSource => ({
    async getEvents(filter) {
      const selector = filter.keys[0][0];
      return selector === reportSelector
        ? {
            events: [{
              from_address: HELPER_ADDRESS,
              block_number: 10,
              transaction_hash: "0x1",
              keys: [reportSelector, reportValue.reportSequence, reportValue.reportIdHash],
              data: [
                reportValue.artifactSha256High,
                reportValue.artifactSha256Low,
                reportValue.authorPublicKeyHash,
              ],
            }],
          }
        : {
            events: [{
              from_address: HELPER_ADDRESS,
              block_number: 10,
              keys: [batchSelector, num.toHex(batchValue.sequence)],
              data: [
                batchValue.reportCount,
                batchValue.artifactSha256High,
                batchValue.artifactSha256Low,
                batchValue.previousBatchSha256High,
                batchValue.previousBatchSha256Low,
              ],
            }],
          };
    },
    async callContract(call) {
      if (call.entrypoint === "get_operator_attestation_public_key") {
        return [OPERATOR_PUBLIC_KEY];
      }
      walletCalls += 1;
      assert.deepEqual(call, {
        contractAddress: "0x1",
        entrypoint: "is_valid_signature",
        calldata: [num.toHex(expectedMessageHash), "0x2", "0x11", "0x12"],
      });
      return verdict;
    },
  });
  const options = {
    rpcUrl: "https://rpc.example/",
    helperAddress: HELPER_ADDRESS,
    ipfsGateway: "https://ipfs.example/",
    out: "feed.json",
  };
  const fetchImpl: typeof fetch = async (input) => {
    const cid = new URL(String(input)).pathname.split("/").at(-1) ?? "";
    const bytes = store.get(cid) ?? new Uint8Array();
    return new Response(Uint8Array.from(bytes).buffer, { status: 200 });
  };

  const outputs: string[] = [];
  assert.equal(await runRebuildFeed(options, {
    source: source(["0x56414c4944"]),
    fetchImpl,
    writeOutput: async (_path, contents) => { outputs.push(contents); },
  }), 1);
  assert.equal(walletCalls, 1);
  assert.equal(outputs.length, 1);
  assert.equal((JSON.parse(outputs[0]) as { posts: unknown[] }).posts.length, 1);

  const rejectedOutputs: string[] = [];
  await assert.rejects(runRebuildFeed(options, {
    source: source(["0x56414c4944", "0xdead"]),
    fetchImpl,
    writeOutput: async (_path, contents) => { rejectedOutputs.push(contents); },
  }), /INVALID_WALLET_VOTE_SIGNATURE/);
  assert.equal(rejectedOutputs.length, 0);
});
