import assert from "node:assert/strict";
import { test } from "node:test";
import { ec, num } from "starknet";
import {
  buildReleasedReportArtifact,
  buildSignalBatch,
  CANARY_SIGNAL_BATCH_ATTESTATION_V1,
  signalBatchAttestationMessage,
  validateReleasedReportArtifact,
  verifySignedBatchChain,
} from "./availability";
import { sha256Hex, starkMessageHash } from "./canonical";
import { verifyStarkSignature } from "./signatures";
import type {
  PublicReportPackage,
  PublicVoteRecord,
  ReleasedReportArtifact,
  SignalBatch,
  SignedSignalBatchArtifact,
  StarkSignature,
} from "./types";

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

function starkSignature(messageHash: string, secret: string): StarkSignature {
  const signature = ec.starkCurve.sign(messageHash, secret);
  return { r: num.toHex(signature.r), s: num.toHex(signature.s) };
}

function makeReleasedArtifact(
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
  const releaseMessage = starkMessageHash({
    action: "canary-public-release",
    version: 1,
    reportId: values.reportId,
    reportHash: values.reportHash,
    publicPackageHash: sha256Hex(values.publicPackage),
  });

  return buildReleasedReportArtifact({
    ...values,
    releaseSignature: starkSignature(releaseMessage, AUTHOR_SECRET),
  });
}

function signedReleasedArtifactValue(
  overrides: Record<string, unknown> = {},
): ReleasedReportArtifact {
  const value: Record<string, unknown> = {
    version: "canary-released-report-v1",
    postId: "post-1",
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0xabc123",
    authorPublicKey: AUTHOR_PUBLIC_KEY,
    publishedAt: "2026-07-28T13:00:00.000Z",
    confirmationKind: "chain",
    publicPackage,
    ...overrides,
  };
  const releaseMessage = starkMessageHash({
    action: "canary-public-release",
    version: 1,
    reportId: value.reportId,
    reportHash: value.reportHash,
    publicPackageHash: sha256Hex(value.publicPackage),
  });
  value.releaseSignature = starkSignature(releaseMessage, AUTHOR_SECRET);
  return value as unknown as ReleasedReportArtifact;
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

function signedBatch(batch: SignalBatch): SignedSignalBatchArtifact {
  const messageHash = starkMessageHash({
    action: "canary-signal-batch-attestation",
    version: 1,
    batchSha256: sha256Hex(batch),
  });
  return {
    version: "canary-signed-signal-batch-v1",
    batch,
    attestation: starkSignature(messageHash, OPERATOR_SECRET),
  };
}

function signedBatchValue(
  batchValue: unknown,
  artifactExtras: Record<string, unknown> = {},
  attestationExtras: Record<string, unknown> = {},
): SignedSignalBatchArtifact {
  const messageHash = starkMessageHash({
    action: "canary-signal-batch-attestation",
    version: 1,
    batchSha256: sha256Hex(batchValue),
  });
  return {
    version: "canary-signed-signal-batch-v1",
    batch: batchValue,
    attestation: {
      ...starkSignature(messageHash, OPERATOR_SECRET),
      ...attestationExtras,
    },
    ...artifactExtras,
  } as unknown as SignedSignalBatchArtifact;
}

function rawBatch(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sequence: 0,
    reportCount: 1,
    previousBatchSha256: null,
    generatedAt: "2026-07-28T13:00:00.000Z",
    votes: [vote()],
    tipAggregates: [
      { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
    ],
    ...overrides,
  };
}

function batch(
  sequence: number,
  previousSignedArtifact: SignedSignalBatchArtifact | null,
  overrides: Partial<
    Pick<SignalBatch, "reportCount" | "votes" | "tipAggregates" | "generatedAt">
  > = {},
): SignalBatch {
  return buildSignalBatch({
    sequence,
    reportCount: 1,
    previousSignedArtifact,
    generatedAt: `2026-07-28T13:0${sequence}:00.000Z`,
    votes: [vote()],
    tipAggregates: [
      { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
    ],
    ...overrides,
  });
}

test("builds the exact released-report artifact from explicit values", () => {
  const artifact = makeReleasedArtifact();

  assert.deepEqual(Object.keys(artifact).sort(), [
    "authorPublicKey",
    "confirmationKind",
    "organizationId",
    "postId",
    "publicPackage",
    "publishedAt",
    "releaseSignature",
    "reportHash",
    "reportId",
    "version",
  ]);
  assert.equal(artifact.version, "canary-released-report-v1");
  assert.equal(artifact.postId, "post-1");
  assert.equal(artifact.publishedAt, "2026-07-28T13:00:00.000Z");
  assert.equal("transactionHash" in artifact, false);
});

test("accepts a released artifact with valid IDs, timestamp, package, and author signature", () => {
  assert.equal(
    validateReleasedReportArtifact(makeReleasedArtifact(), verifyStarkSignature),
    true,
  );
});

test("rejects malformed released-artifact IDs", () => {
  assert.equal(
    validateReleasedReportArtifact(makeReleasedArtifact({ postId: "" }), verifyStarkSignature),
    false,
  );
  assert.equal(
    validateReleasedReportArtifact(makeReleasedArtifact({ reportId: "" }), verifyStarkSignature),
    false,
  );
  assert.equal(
    validateReleasedReportArtifact(
      makeReleasedArtifact({ organizationId: "bad organization" }),
      verifyStarkSignature,
    ),
    false,
  );
});

test("rejects a noncanonical release timestamp", () => {
  assert.equal(
    validateReleasedReportArtifact(
      makeReleasedArtifact({ publishedAt: "2026-07-28" }),
      verifyStarkSignature,
    ),
    false,
  );
});

test("rejects a public package that does not match the release authorization", () => {
  const changedPackage = makeReleasedArtifact();
  changedPackage.publicPackage = { ...changedPackage.publicPackage, body: "Substituted body" };
  assert.equal(validateReleasedReportArtifact(changedPackage, verifyStarkSignature), false);
});

test("rejects an invalid author release signature", () => {
  const changedSignature = makeReleasedArtifact();
  changedSignature.releaseSignature = { r: "0x1", s: "0x1" };
  assert.equal(validateReleasedReportArtifact(changedSignature, verifyStarkSignature), false);
});

test("rejects genuinely signed released artifacts with noncanonical runtime schemas", () => {
  const validSignatureWithExtraField = signedReleasedArtifactValue();
  validSignatureWithExtraField.releaseSignature = {
    ...validSignatureWithExtraField.releaseSignature,
    recovery: "0x0",
  } as StarkSignature;
  const validSignatureWithUppercaseFelt = signedReleasedArtifactValue();
  validSignatureWithUppercaseFelt.releaseSignature = {
    ...validSignatureWithUppercaseFelt.releaseSignature,
    r: validSignatureWithUppercaseFelt.releaseSignature.r.toUpperCase(),
  };
  const candidates: Array<[string, ReleasedReportArtifact]> = [
    ["null public package", signedReleasedArtifactValue({ publicPackage: null })],
    [
      "incorrect package field type",
      signedReleasedArtifactValue({ publicPackage: { ...publicPackage, title: 7 } }),
    ],
    [
      "extra package field",
      signedReleasedArtifactValue({ publicPackage: { ...publicPackage, internal: true } }),
    ],
    [
      "extra evidence field",
      signedReleasedArtifactValue({
        publicPackage: {
          ...publicPackage,
          evidence: [{ label: "Public record", url: "https://example.com", secret: true }],
        },
      }),
    ],
    [
      "invalid evidence field type",
      signedReleasedArtifactValue({
        publicPackage: {
          ...publicPackage,
          evidence: [{ label: "Public record", url: 7 }],
        },
      }),
    ],
    [
      "evidence without public content",
      signedReleasedArtifactValue({
        publicPackage: { ...publicPackage, evidence: [{ label: "Public record" }] },
      }),
    ],
    ["non-string report hash", signedReleasedArtifactValue({ reportHash: 7 })],
    ["noncanonical report hash", signedReleasedArtifactValue({ reportHash: "0xABC123" })],
    ["extra artifact field", signedReleasedArtifactValue({ transactionHash: "0x123" })],
    ["extra signature field", validSignatureWithExtraField],
    ["noncanonical signature felt", validSignatureWithUppercaseFelt],
  ];

  assert.deepEqual(
    candidates.map(([, candidate]) =>
      validateReleasedReportArtifact(candidate, verifyStarkSignature)),
    candidates.map(() => false),
    candidates.map(([name]) => name).join(", "),
  );
});

test("fails closed for a non-object released artifact", () => {
  assert.equal(
    validateReleasedReportArtifact(null as unknown as ReleasedReportArtifact, verifyStarkSignature),
    false,
  );
});

test("post ID and publication time change the artifact digest but remain outside release authorization", () => {
  const original = makeReleasedArtifact();
  const changedPostId = { ...original, postId: "post-2" };
  const changedPublishedAt = { ...original, publishedAt: "2026-07-28T14:00:00.000Z" };

  assert.notEqual(sha256Hex(changedPostId), sha256Hex(original));
  assert.notEqual(sha256Hex(changedPublishedAt), sha256Hex(original));
  assert.equal(validateReleasedReportArtifact(changedPostId, verifyStarkSignature), true);
  assert.equal(validateReleasedReportArtifact(changedPublishedAt, verifyStarkSignature), true);
});

test("uses the exact signal-batch attestation domain and unsigned batch digest", () => {
  const unsignedBatch = batch(0, null);

  assert.deepEqual(CANARY_SIGNAL_BATCH_ATTESTATION_V1, {
    action: "canary-signal-batch-attestation",
    version: 1,
  });
  assert.equal(
    signalBatchAttestationMessage(unsignedBatch),
    starkMessageHash({
      action: "canary-signal-batch-attestation",
      version: 1,
      batchSha256: sha256Hex(unsignedBatch),
    }),
  );
});

test("builds a full signal snapshot", () => {
  const first = signedBatch(batch(0, null));
  const second = batch(1, first, {
    reportCount: 2,
    votes: [vote(), vote({ postId: "post-2", walletAddress: "0x2", intentId: "intent-2" })],
    tipAggregates: [
      { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
      { postId: "post-2", tipBoost: 0, walletTipPoints: [], tipsOpen: false },
    ],
  });

  assert.equal(second.votes.length, 2);
  assert.equal(second.tipAggregates.length, 2);
});

test("rejects a signal snapshot whose aggregate count does not match report count", () => {
  assert.throws(
    () => buildSignalBatch({
      sequence: 0,
      reportCount: 0,
      previousSignedArtifact: null,
      generatedAt: "2026-07-28T13:00:00.000Z",
      votes: [],
      tipAggregates: [
        { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
      ],
    }),
    /full signal snapshot/,
  );
});

test("rejects duplicate normalized voter/post states at batch construction", () => {
  assert.throws(
    () => buildSignalBatch({
      sequence: 0,
      reportCount: 1,
      previousSignedArtifact: null,
      generatedAt: "2026-07-28T13:00:00.000Z",
      votes: [
        vote({ walletAddress: "0x01", direction: "up" }),
        vote({ walletAddress: "0x1", direction: "down", intentId: "intent-2" }),
      ],
      tipAggregates: [
        { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
      ],
    }),
    /full signal snapshot/,
  );
});

test("rejects noncanonical values at batch construction", () => {
  assert.throws(
    () => buildSignalBatch({
      sequence: 0,
      reportCount: 1,
      previousSignedArtifact: null,
      generatedAt: "today",
      votes: [vote()],
      tipAggregates: [
        { postId: "post-1", tipBoost: 1.5, walletTipPoints: [1, 2], tipsOpen: true },
      ],
    }),
    /full signal snapshot/,
  );
});

test("links a batch to the previous signed artifact digest", () => {
  const first = signedBatch(batch(0, null));
  const second = batch(1, first);

  assert.equal(second.previousBatchSha256, sha256Hex(first));
  assert.notEqual(second.previousBatchSha256, sha256Hex(first.batch));
});

test("accepts an empty signed-batch chain", () => {
  assert.equal(verifySignedBatchChain([], OPERATOR_PUBLIC_KEY, verifyStarkSignature), true);
});

test("accepts a valid signed full-snapshot chain", () => {
  const first = signedBatch(batch(0, null));
  const second = signedBatch(batch(1, first));

  assert.equal(
    verifySignedBatchChain([first, second], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    true,
  );
});

test("rejects a nonzero signed-batch chain head", () => {
  const nonzeroHead = signedBatch(batch(1, null));
  assert.equal(
    verifySignedBatchChain([nonzeroHead], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    false,
  );
});

test("rejects a signed-batch sequence gap", () => {
  const first = signedBatch(batch(0, null));
  const gap = signedBatch({ ...batch(1, first), sequence: 2 });
  assert.equal(verifySignedBatchChain([first, gap], OPERATOR_PUBLIC_KEY, verifyStarkSignature), false);
});

test("rejects a rewrite of a signed artifact already linked by its successor", () => {
  const first = signedBatch(batch(0, null));
  const second = signedBatch(batch(1, first));
  const rewrittenFirst = signedBatch({ ...first.batch, generatedAt: "2026-07-28T12:59:00.000Z" });
  assert.equal(
    verifySignedBatchChain([rewrittenFirst, second], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    false,
  );
});

test("rejects a pointer to the previous unsigned batch", () => {
  const first = signedBatch(batch(0, null));
  const unsignedPointerBatch: SignalBatch = {
    ...batch(1, first),
    previousBatchSha256: sha256Hex(first.batch),
  };
  const unsignedPointer = signedBatch(unsignedPointerBatch);
  assert.equal(
    verifySignedBatchChain([first, unsignedPointer], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    false,
  );
});

test("rejects a bad operator attestation", () => {
  const first = signedBatch(batch(0, null));
  const badAttestation: SignedSignalBatchArtifact = {
    ...first,
    attestation: { r: "0x1", s: "0x1" },
  };
  assert.equal(
    verifySignedBatchChain([badAttestation], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    false,
  );
});

test("rejects duplicate voter/post states using normalized wallet identity", () => {
  const duplicateVotes = signedBatch({
    ...batch(0, null),
    votes: [
      vote({ walletAddress: "0x01", direction: "up" }),
      vote({ walletAddress: "0x1", direction: "down", intentId: "intent-2" }),
    ],
  });

  assert.equal(
    verifySignedBatchChain([duplicateVotes], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    false,
  );
});

test("rejects duplicate per-post tip aggregates", () => {
  const duplicateTips = signedBatch({
    ...batch(0, null),
    tipAggregates: [
      { postId: "post-1", tipBoost: 1, walletTipPoints: [1], tipsOpen: true },
      { postId: "post-1", tipBoost: 2, walletTipPoints: [2], tipsOpen: false },
    ],
  });

  assert.equal(
    verifySignedBatchChain([duplicateTips], OPERATOR_PUBLIC_KEY, verifyStarkSignature),
    false,
  );
});

test("rejects genuinely attested batches with noncanonical runtime schemas", () => {
  const validVote = vote();
  const validTip = {
    postId: "post-1",
    tipBoost: 1.5,
    walletTipPoints: [1, 2],
    tipsOpen: true,
  };
  const uppercaseAttestation = signedBatchValue(rawBatch());
  uppercaseAttestation.attestation = {
    ...uppercaseAttestation.attestation,
    r: uppercaseAttestation.attestation.r.toUpperCase(),
  };
  const candidates: Array<[string, SignedSignalBatchArtifact]> = [
    ["extra artifact field", signedBatchValue(rawBatch(), { cid: "bafy-invalid" })],
    ["extra batch field", signedBatchValue(rawBatch({ delta: true }))],
    ["invalid generated timestamp", signedBatchValue(rawBatch({ generatedAt: "today" }))],
    ["invalid vote direction", signedBatchValue(rawBatch({ votes: [{ ...validVote, direction: "sideways" }] }))],
    ["invalid vote post ID", signedBatchValue(rawBatch({ votes: [{ ...validVote, postId: "" }] }))],
    ["invalid vote intent ID", signedBatchValue(rawBatch({ votes: [{ ...validVote, intentId: "" }] }))],
    ["noncanonical vote wallet", signedBatchValue(rawBatch({ votes: [{ ...validVote, walletAddress: "0XABC" }] }))],
    ["invalid vote signature", signedBatchValue(rawBatch({ votes: [{ ...validVote, signature: [] }] }))],
    ["noncanonical vote signature felt", signedBatchValue(rawBatch({ votes: [{ ...validVote, signature: ["0x01", "0x2"] }] }))],
    ["invalid vote chain", signedBatchValue(rawBatch({ votes: [{ ...validVote, chainId: "" }] }))],
    ["invalid vote timestamp", signedBatchValue(rawBatch({ votes: [{ ...validVote, updatedAt: "today" }] }))],
    ["extra vote field", signedBatchValue(rawBatch({ votes: [{ ...validVote, private: true }] }))],
    ["invalid tip post ID", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, postId: "" }] }))],
    ["negative tip boost", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, tipBoost: -1 }] }))],
    ["non-finite tip boost", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, tipBoost: Number.POSITIVE_INFINITY }] }))],
    ["negative wallet points", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, walletTipPoints: [-1] }] }))],
    ["excess wallet points", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, walletTipPoints: [6] }] }))],
    ["fractional wallet points", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, walletTipPoints: [1.5] }] }))],
    ["invalid wallet-points collection", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, walletTipPoints: "1" }] }))],
    ["invalid tips-open state", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, tipsOpen: "yes" }] }))],
    ["extra tip field", signedBatchValue(rawBatch({ tipAggregates: [{ ...validTip, amount: "100" }] }))],
    ["extra attestation field", signedBatchValue(rawBatch(), {}, { recovery: "0x0" })],
    ["noncanonical attestation felt", uppercaseAttestation],
  ];

  assert.deepEqual(
    candidates.map(([, candidate]) =>
      verifySignedBatchChain([candidate], OPERATOR_PUBLIC_KEY, verifyStarkSignature)),
    candidates.map(() => false),
    candidates.map(([name]) => name).join(", "),
  );
});
