import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalJson, sha256Hex } from "@/domain/canonical";
import type {
  DatabaseState,
  SignalBatch,
  SignedSignalBatchArtifact,
  VoteRecord,
} from "@/domain/types";
import { assembleSignalBatch } from "./signal-batches";

const GENERATED_AT = "2026-07-28T18:00:00.000Z";

function previousArtifact(): SignedSignalBatchArtifact {
  return {
    version: "canary-signed-signal-batch-v1",
    batch: {
      sequence: 4,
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
  const batch = assembleSignalBatch(state(), prior, GENERATED_AT);

  const expected: SignalBatch = {
    sequence: 5,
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

  const batch = assembleSignalBatch(current, previousArtifact(), GENERATED_AT);

  assert.deepEqual(batch.votes, []);
  assert.deepEqual(batch.tipAggregates, [
    { postId: "post-a", tipBoost: 0, walletTipPoints: [], tipsOpen: false },
    { postId: "post-b", tipBoost: 0, walletTipPoints: [], tipsOpen: true },
  ]);
});

test("rejects two persisted voters that normalize to the same wallet on one post", () => {
  const current = state();
  current.votes = [
    vote({ walletId: "hmac-one", voterAddress: "0x01" }),
    vote({ walletId: "hmac-two", voterAddress: "0X0001", intentId: "intent-two" }),
  ];

  assert.throws(
    () => assembleSignalBatch(current, null, GENERATED_AT),
    /duplicate normalized voter/i,
  );
});

test("fails closed for complete but invalid proof data while omitting legacy rows", () => {
  const legacy = state();
  legacy.votes = [vote({ chainId: undefined })];
  assert.deepEqual(assembleSignalBatch(legacy, null, GENERATED_AT).votes, []);

  const invalid = state();
  invalid.votes = [vote({ signature: ["not-a-felt", "0x2"] })];
  assert.throws(
    () => assembleSignalBatch(invalid, null, GENERATED_AT),
    /invalid vote proof/i,
  );
});
