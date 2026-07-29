import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import { DomainError } from "@/domain/errors";
import { buildReleasedReportArtifact } from "@/domain/availability";
import type {
  CiphertextEnvelope,
  Organization,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
  StarkSignature,
} from "@/domain/types";
import { CanaryService } from "./canary-service";
import { LocalContentAddressedStore } from "./content-store";
import { FileRepository } from "./file-repository";
import type {
  ChainCommitmentVerifier,
  ContentStore,
  FinalizedSignalReader,
  PublicationAnchorVerifier,
  Strk20Reconciler,
  WalletVoteVerifier,
} from "./ports";

const temporaryDirectories: string[] = [];
const validSignature: StarkSignature = { r: "0x1", s: "0x1" };
const validWalletSignature = ["0x1", "0x2"];
const DEFAULT_NOW = "2026-07-29T00:00:00.000Z";

afterEach(async () => {
  await Promise.all(temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true })));
});

async function fixture(options: {
  now?: () => Date;
  reconciler?: Strk20Reconciler;
  commitmentVerifier?: ChainCommitmentVerifier;
  walletVoteVerifier?: WalletVoteVerifier;
  publicationAnchorVerifier?: PublicationAnchorVerifier;
  finalizedSignalReader?: FinalizedSignalReader;
  contentStore?: ContentStore;
  mode?: "real" | "demo";
} = {}) {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-test-"));
  temporaryDirectories.push(directory);
  const organization: Organization = {
    id: "org-1",
    name: "Test Organization",
    slug: "test-org",
    encryptionPublicKey: "0x123",
    rewardTokenAddress: "0x555",
    rewardTokenSymbol: "TST",
    minimumTip: "100",
    active: true,
    createdAt: "2026-07-25T00:00:00.000Z",
  };
  const repository = new FileRepository(path.join(directory, "canary.json"), organization);
  const commitmentVerifier: ChainCommitmentVerifier = options.commitmentVerifier ?? {
    async verify() {
      return { kind: "chain", status: "confirmed" };
    },
  };
  const reconciler: Strk20Reconciler = options.reconciler ?? {
    async reconcile() {
      return { kind: "chain", transactionStatus: "confirmed", reconciled: true };
    },
  };
  const service = new CanaryService({
    repository,
    contentStore: options.contentStore ?? new LocalContentAddressedStore(path.join(directory, "cas")),
    commitmentVerifier,
    reconciler,
    walletVoteVerifier: options.walletVoteVerifier ?? {
      async verify() {
        return { kind: "chain", valid: true };
      },
    },
    serverSecret: "test-secret-with-at-least-thirty-two-characters",
    chainId: "SN_SEPOLIA",
    commitmentConfig: {
      chainId: "SN_SEPOLIA",
      helperAddress: "0x444",
      tokenAddress: organization.rewardTokenAddress,
      amount: "0x1",
    },
    availabilityConfig: {
      mode: options.mode ?? "real",
      publicationHelperAddress:
        "0x0000000000000000000000000000000000000000000000000000000000000444",
    },
    publicationAnchorVerifier: options.publicationAnchorVerifier ?? {
      async verifyReportPublished() {
        return { status: "accepted", reportSequence: 0 };
      },
    },
    finalizedSignalReader: options.finalizedSignalReader ?? {
      async latest() {
        return null;
      },
    },
    now: options.now ?? (() => new Date(DEFAULT_NOW)),
    signatureVerifier: (_publicKey, _messageHash, signature) => signature.s === "0x1",
  });
  return { directory, organization, repository, service };
}

async function submittedFixture(options: Parameters<typeof fixture>[0] = {}) {
  const context = await fixture(options);
  const envelope: CiphertextEnvelope = {
    version: "canary-envelope-v1",
    algorithm: "x25519-xsalsa20-poly1305",
    ephemeralPublicKey: "base64-public-key",
    nonce: "base64-nonce",
    ciphertext: "base64-ciphertext",
  };
  const report = await context.service.submitReport({
    reportId: "report-1",
    organizationId: context.organization.id,
    encryptedDigest: sha256Hex(envelope),
    reportHash: "0x123456",
    authorPublicKey: "0xabc",
    authorSignature: validSignature,
    commitmentTransactionHash: "0x111",
    envelope,
  });
  return { ...context, envelope, report };
}

async function publishedFixture(options: Parameters<typeof fixture>[0] = {}) {
  const context = await submittedFixture(options);
  const { report } = context;
  const artifact = buildReleasedReportArtifact({
      postId: "post-1",
      reportId: report.id,
      organizationId: context.organization.id,
      reportHash: report.reportHash,
      authorPublicKey: report.authorPublicKey,
      releaseSignature: validSignature,
      publishedAt: report.createdAt,
      confirmationKind: options.mode === "demo" ? "demo" : "chain",
      publicPackage: {
      title: "Released report",
      summary: "Summary",
      body: "Deliberately public body",
      evidence: [{ label: "Evidence", content: "Deliberately public evidence" }],
      },
    });
  const post = await context.service.publishReport({
    reportId: report.id,
    artifact,
    artifactSha256: sha256Hex(artifact),
    publicationTransactionHash: options.mode === "demo" ? undefined : "0x222",
  });
  return { ...context, post, artifact };
}

test("real feed and direct post expose persisted anchored artifact provenance", async () => {
  const context = await publishedFixture();
  const expectedCid = cidV1FromSha256Hex(sha256Hex(context.artifact));
  const state = await context.repository.read();

  assert.equal(context.post.releasedArtifactCid, expectedCid);
  assert.equal(state.posts[0].releaseArtifactCid, expectedCid);
  assert.equal(state.posts[0].releaseArtifactReplication, "local");
  assert.deepEqual(context.post.anchor, {
    transactionHash: "0x222",
    replication: "local",
    verification: "anchored",
  });
  assert.deepEqual((await context.service.listFeed())[0].anchor, context.post.anchor);
  assert.deepEqual(
    (await context.service.getPublicPost(context.post.id)).anchor,
    context.post.anchor,
  );
});

test("an exact publication retry upgrades failed replication without changing the accepted anchor", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-replication-provenance-"));
  temporaryDirectories.push(directory);
  const local = new LocalContentAddressedStore(path.join(directory, "cas"));
  let writes = 0;
  let verifierCalls = 0;
  const contentStore: ContentStore = {
    putEncryptedEnvelope: (envelope) => local.putEncryptedEnvelope(envelope),
    async putPublicArtifact(artifact) {
      writes += 1;
      const stored = await local.putPublicArtifact(artifact);
      return {
        cid: stored.cid,
        replication: writes === 1 ? "failed" as const : "replicated" as const,
      };
    },
  };
  const context = await submittedFixture({
    contentStore,
    publicationAnchorVerifier: {
      async verifyReportPublished() {
        verifierCalls += 1;
        return { status: "accepted", reportSequence: 0 };
      },
    },
  });
  const input = publicationInput();

  const first = await context.service.publishReport(input);
  assert.equal(first.publicationStatus, "anchored");
  assert.equal(first.anchor.replication, "failed");
  const retried = await context.service.publishReport(input);

  assert.equal(retried.publicationStatus, "anchored");
  assert.equal(retried.anchor.replication, "replicated");
  assert.equal(retried.anchor.transactionHash, first.anchor.transactionHash);
  assert.equal(retried.releasedArtifactCid, first.releasedArtifactCid);
  assert.equal((await context.repository.read()).posts[0].releaseArtifactReplication, "replicated");
  assert.equal(writes, 2);
  assert.equal(verifierCalls, 1);
});

function expectDomainCode(code: DomainError["code"]) {
  return (error: unknown) => error instanceof DomainError && error.code === code;
}

function publicationInput(
  overrides: Partial<ReleasedReportArtifact> = {},
  publicationTransactionHash: string | undefined = "0x222",
) {
  const artifact = buildReleasedReportArtifact({
    postId: "client-post-1",
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123456",
    authorPublicKey: "0xabc",
    releaseSignature: validSignature,
    publishedAt: "2026-07-29T00:00:00.000Z",
    confirmationKind: "chain",
    publicPackage: {
      title: "Released report",
      summary: "Summary",
      body: "Deliberately public body",
      evidence: [{ label: "Evidence", content: "Deliberately public evidence" }],
    },
    ...overrides,
  });
  return {
    reportId: artifact.reportId,
    artifact,
    artifactSha256: sha256Hex(artifact),
    publicationTransactionHash,
  };
}

test("release requires confirmation and becomes immutable immediately", async () => {
  const { repository, service } = await fixture();
  await repository.transaction((state) => {
    state.reports.push({
      id: "pending-report",
      organizationId: "org-1",
      reportHash: "0x123",
      encryptedDigest: "0x456",
      authorPublicKey: "0xabc",
      authorSignature: validSignature,
      envelope: {
        version: "canary-envelope-v1",
        algorithm: "test",
        ephemeralPublicKey: "public",
        nonce: "nonce",
        ciphertext: "ciphertext",
      },
      storageCid: "sha256-pending",
      commitmentTransactionHash: "0x111",
      confirmationKind: "chain",
      status: "pending",
      createdAt: "2026-07-25T00:00:00.000Z",
    });
  });
  await assert.rejects(
    service.publishReport(publicationInput({
      reportId: "pending-report",
      reportHash: "0x123",
      publicPackage: { title: "A", summary: "B", body: "C", evidence: [] },
    })),
    expectDomainCode("CONFLICT"),
  );

  const published = await publishedFixture();
  const same = await published.service.publishReport({
    reportId: published.report.id,
    artifact: published.artifact,
    artifactSha256: sha256Hex(published.artifact),
    publicationTransactionHash: "0x222",
  });
  assert.equal(same.id, published.post.id);
  const replacement = {
    ...published.artifact,
    publicPackage: { ...published.post.publicPackage, body: "Replaced" },
  };
  await assert.rejects(
    published.service.publishReport({
      reportId: published.report.id,
      artifact: replacement,
      artifactSha256: sha256Hex(replacement),
      publicationTransactionHash: "0x222",
    }),
    expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
  );
});

test("a pending publication candidate preserves client values, excludes the feed, and anchors only on exact retry", async () => {
  const outcomes: Array<"pending" | "accepted"> = ["pending", "accepted"];
  const verified: Parameters<PublicationAnchorVerifier["verifyReportPublished"]>[0][] = [];
  const context = await submittedFixture({
    publicationAnchorVerifier: {
      async verifyReportPublished(input) {
        verified.push(input);
        const status = outcomes.shift() ?? "accepted";
        return status === "accepted"
          ? { status, reportSequence: 0 }
          : { status };
      },
    },
  });
  const input = publicationInput();

  const pending = await context.service.publishReport(input);
  assert.equal(pending.id, input.artifact.postId);
  assert.equal(pending.publishedAt, input.artifact.publishedAt);
  assert.equal(pending.publicationStatus, "pending");
  let state = await context.repository.read();
  assert.deepEqual(state.posts[0].releaseArtifact, input.artifact);
  assert.equal(state.posts[0].releaseArtifactSha256, input.artifactSha256);
  assert.equal(state.posts[0].anchorTransactionHash, "0x222");
  assert.equal(state.posts[0].publicationStatus, "pending");
  assert.deepEqual(await context.service.listFeed(), []);
  await assert.rejects(
    context.service.getPublicPost(input.artifact.postId),
    expectDomainCode("NOT_FOUND"),
  );

  await assert.rejects(
    context.service.publishReport({ ...input, publicationTransactionHash: "0x333" }),
    expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
  );

  const anchored = await context.service.publishReport(input);
  assert.equal(anchored.publicationStatus, "anchored");
  assert.deepEqual((await context.service.listFeed()).map((post) => post.id), [input.artifact.postId]);
  state = await context.repository.read();
  assert.equal(state.posts[0].publicationStatus, "anchored");
  assert.equal(state.posts[0].id, "client-post-1");
  assert.equal(state.posts[0].publishedAt, "2026-07-29T00:00:00.000Z");
  assert.equal(verified.length, 2);

  const idempotent = await context.service.publishReport(input);
  assert.equal(idempotent.id, anchored.id);
  assert.equal((await context.repository.read()).posts.length, 1);

  for (const conflicting of [
    { ...input, publicationTransactionHash: "0x999" },
    (() => {
      const artifact = { ...input.artifact, postId: "client-post-2" };
      return { ...input, artifact, artifactSha256: sha256Hex(artifact) };
    })(),
    (() => {
      const artifact = { ...input.artifact, publishedAt: "2026-07-29T00:00:01.000Z" };
      return { ...input, artifact, artifactSha256: sha256Hex(artifact) };
    })(),
  ]) {
    await assert.rejects(
      context.service.publishReport(conflicting),
      expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
    );
  }
});

test("publication rejects an inexact complete-artifact digest before storage or receipt verification", async () => {
  let verifierCalls = 0;
  let artifactWrites = 0;
  const contentDirectory = await mkdtemp(path.join(os.tmpdir(), "canary-artifact-"));
  temporaryDirectories.push(contentDirectory);
  const local = new LocalContentAddressedStore(path.join(contentDirectory, "cas"));
  const contentStore: ContentStore = {
    putEncryptedEnvelope: (envelope) => local.putEncryptedEnvelope(envelope),
    async putPublicArtifact(artifact) {
      artifactWrites += 1;
      return local.putPublicArtifact(artifact);
    },
  };
  const context = await submittedFixture({
    contentStore,
    publicationAnchorVerifier: {
      async verifyReportPublished() {
        verifierCalls += 1;
        return { status: "accepted", reportSequence: 0 };
      },
    },
  });
  const input = publicationInput();
  await assert.rejects(
    context.service.publishReport({ ...input, artifactSha256: `0x${"00".repeat(32)}` }),
    expectDomainCode("MALFORMED_INPUT"),
  );
  assert.equal(verifierCalls, 0);
  assert.equal(artifactWrites, 0);
  assert.equal((await context.repository.read()).posts.length, 0);
});

test("a failed publication may resubmit only the same artifact with a different transaction", async () => {
  const transactions: string[] = [];
  const context = await submittedFixture({
    publicationAnchorVerifier: {
      async verifyReportPublished(input) {
        transactions.push(input.transactionHash);
        return input.transactionHash === "0xf1"
          ? { status: "failed", reason: "TRANSACTION_REVERTED" }
          : { status: "accepted", reportSequence: 0 };
      },
    },
  });
  const failedInput = publicationInput({}, "0xf1");
  const failed = await context.service.publishReport(failedInput);
  assert.equal(failed.publicationStatus, "failed");
  assert.deepEqual(await context.service.listFeed(), []);

  const replacement = { ...failedInput.artifact, postId: "replacement-post" };
  await assert.rejects(
    context.service.publishReport({
      ...failedInput,
      artifact: replacement,
      artifactSha256: sha256Hex(replacement),
      publicationTransactionHash: "0xf2",
    }),
    expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
  );

  const anchored = await context.service.publishReport({
    ...failedInput,
    publicationTransactionHash: "0xf2",
  });
  assert.equal(anchored.publicationStatus, "anchored");
  assert.deepEqual(transactions, ["0xf1", "0xf2"]);
});

test("accepted noncanonical publication failures are terminal while reverted failures are retryable", async () => {
  const transactions: string[] = [];
  const context = await submittedFixture({
    publicationAnchorVerifier: {
      async verifyReportPublished(input) {
        transactions.push(input.transactionHash);
        if (input.transactionHash === "0xf1") {
          return {
            status: "failed",
            reason: "TRANSACTION_REVERTED",
          } as const;
        }
        if (input.transactionHash === "0xf2") {
          return {
            status: "failed",
            reason: "REPORT_PUBLISHED_EVENT_MISMATCH",
          } as const;
        }
        return { status: "accepted", reportSequence: 0 } as const;
      },
    },
  });
  const artifact = publicationInput({}, "0xf1");

  const retryable = await context.service.publishReport(artifact);
  assert.equal(retryable.publicationStatus, "failed");
  assert.equal(retryable.publicationRetryable, true);
  let state = await context.repository.read();
  assert.equal(state.posts[0].publicationFailureKind, "retryable");

  const terminal = await context.service.publishReport({
    ...artifact,
    publicationTransactionHash: "0xf2",
  });
  assert.equal(terminal.publicationStatus, "failed");
  assert.equal(terminal.publicationRetryable, false);
  state = await context.repository.read();
  assert.equal(state.posts[0].publicationFailureKind, "terminal");
  assert.equal(state.posts[0].anchorTransactionHash, "0xf2");

  const exactTerminalRetry = await context.service.publishReport({
    ...artifact,
    publicationTransactionHash: "0xf2",
  });
  assert.equal(exactTerminalRetry.publicationRetryable, false);
  await assert.rejects(
    context.service.publishReport({ ...artifact, publicationTransactionHash: "0xf3" }),
    expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
  );
  assert.deepEqual(transactions, ["0xf1", "0xf2"]);
  assert.deepEqual(await context.service.listFeed(), []);
});

test("concurrent exact retries never downgrade an anchored publication to pending", async () => {
  let verifierCalls = 0;
  let releaseFirst!: () => void;
  let firstStarted!: () => void;
  const started = new Promise<void>((resolve) => { firstStarted = resolve; });
  const firstGate = new Promise<void>((resolve) => { releaseFirst = resolve; });
  const context = await submittedFixture({
    publicationAnchorVerifier: {
      async verifyReportPublished() {
        verifierCalls += 1;
        if (verifierCalls === 1) {
          firstStarted();
          await firstGate;
          return { status: "pending" };
        }
        return { status: "accepted", reportSequence: 0 };
      },
    },
  });
  const input = publicationInput();
  const slowPending = context.service.publishReport(input);
  await started;
  const accepted = await context.service.publishReport(input);
  assert.equal(accepted.publicationStatus, "anchored");
  releaseFirst();
  await slowPending;

  assert.equal((await context.repository.read()).posts[0].publicationStatus, "anchored");
});

test("the first valid publication candidate wins before slower storage or receipt work", async () => {
  let releaseFirstWrite!: () => void;
  let firstWriteStarted!: () => void;
  const firstWrite = new Promise<void>((resolve) => { firstWriteStarted = resolve; });
  const writeGate = new Promise<void>((resolve) => { releaseFirstWrite = resolve; });
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-candidate-race-"));
  temporaryDirectories.push(directory);
  const local = new LocalContentAddressedStore(path.join(directory, "cas"));
  const context = await submittedFixture({
    contentStore: {
      putEncryptedEnvelope: (envelope) => local.putEncryptedEnvelope(envelope),
      async putPublicArtifact(artifact) {
        if (artifact.version === "canary-released-report-v1" && artifact.postId === "candidate-a") {
          firstWriteStarted();
          await writeGate;
        }
        return local.putPublicArtifact(artifact);
      },
    },
  });
  const candidateA = publicationInput({ postId: "candidate-a" });
  const candidateB = publicationInput({ postId: "candidate-b" }, "0x333");

  const slowA = context.service.publishReport(candidateA);
  await firstWrite;
  const fastB = context.service.publishReport(candidateB);
  const fastBResult = await fastB.then(
    (value) => ({ status: "fulfilled" as const, value }),
    (reason: unknown) => ({ status: "rejected" as const, reason }),
  );
  releaseFirstWrite();
  const slowAResult = await slowA.then(
    (value) => ({ status: "fulfilled" as const, value }),
    (reason: unknown) => ({ status: "rejected" as const, reason }),
  );
  assert.equal(slowAResult.status, "fulfilled");
  assert.equal(fastBResult.status, "rejected");
  if (slowAResult.status === "fulfilled") assert.equal(slowAResult.value.id, "candidate-a");
  if (fastBResult.status === "rejected") {
    assert.ok(expectDomainCode("DUPLICATE_REPORT_PUBLICATION")(fastBResult.reason));
  }
  const state = await context.repository.read();
  assert.equal(state.posts.length, 1);
  assert.equal(state.posts[0].id, "candidate-a");
  assert.equal(state.reports[0].postId, "candidate-a");
});

test("a reserved candidate survives storage failure, rejects replacement, and completes on exact retry", async () => {
  let writes = 0;
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-storage-retry-"));
  temporaryDirectories.push(directory);
  const local = new LocalContentAddressedStore(path.join(directory, "cas"));
  const context = await submittedFixture({
    contentStore: {
      async putEncryptedEnvelope() { return { cid: "encrypted" }; },
      async putPublicArtifact(artifact) {
        writes += 1;
        if (writes === 1) throw new Error("storage temporarily unavailable");
        return local.putPublicArtifact(artifact);
      },
    },
  });
  const first = publicationInput({ postId: "reserved-post" });
  await assert.rejects(context.service.publishReport(first), /storage temporarily unavailable/);
  await assert.rejects(
    context.service.publishReport(publicationInput({ postId: "replacement-post" }, "0x333")),
    expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
  );
  const state = await context.repository.read();
  assert.equal(state.posts.length, 1);
  assert.equal(state.posts[0].id, "reserved-post");
  const completed = await context.service.publishReport(first);
  assert.equal(completed.publicationStatus, "anchored");
  assert.equal(writes, 2);
});

test("a demo reservation is excluded until its public artifact is durably stored", async () => {
  const context = await submittedFixture({
    mode: "demo",
    contentStore: {
      async putEncryptedEnvelope() { return { cid: "encrypted" }; },
      async putPublicArtifact() { throw new Error("demo storage unavailable"); },
    },
  });
  const input = {
    ...publicationInput({ confirmationKind: "demo" }),
    publicationTransactionHash: undefined,
  };
  await assert.rejects(context.service.publishReport(input), /demo storage unavailable/);
  assert.deepEqual(await context.service.listFeed(), []);
  const state = await context.repository.read();
  assert.equal(state.posts.length, 1);
  assert.equal(state.posts[0].publicationStatus, "pending");
});

test("post IDs are globally unique across sequential and concurrent report publication", async () => {
  const context = await submittedFixture();
  const envelope: CiphertextEnvelope = {
    version: "canary-envelope-v1",
    algorithm: "test",
    ephemeralPublicKey: "public",
    nonce: "nonce",
    ciphertext: "second-report",
  };
  const second = await context.service.submitReport({
    reportId: "report-2",
    organizationId: context.organization.id,
    encryptedDigest: sha256Hex(envelope),
    reportHash: "0x654321",
    authorPublicKey: "0xdef",
    authorSignature: validSignature,
    commitmentTransactionHash: "0x112",
    envelope,
  });
  const firstInput = publicationInput({ postId: "globally-shared-post" });
  const secondArtifact = buildReleasedReportArtifact({
    ...firstInput.artifact,
    postId: "globally-shared-post",
    reportId: second.id,
    reportHash: second.reportHash,
    authorPublicKey: second.authorPublicKey,
  });
  const secondInput = {
    reportId: second.id,
    artifact: secondArtifact,
    artifactSha256: sha256Hex(secondArtifact),
    publicationTransactionHash: "0x333",
  };

  const concurrent = await Promise.allSettled([
    context.service.publishReport(firstInput),
    context.service.publishReport(secondInput),
  ]);
  assert.equal(concurrent.filter((result) => result.status === "fulfilled").length, 1);
  const rejected = concurrent.find((result) => result.status === "rejected");
  assert.ok(rejected?.status === "rejected");
  assert.ok(expectDomainCode("DUPLICATE_REPORT_PUBLICATION")(rejected.reason));
  const state = await context.repository.read();
  assert.equal(state.posts.filter((post) => post.id === "globally-shared-post").length, 1);
  const losingInput = state.posts[0].reportId === firstInput.reportId ? secondInput : firstInput;
  await assert.rejects(
    context.service.publishReport(losingInput),
    expectDomainCode("DUPLICATE_REPORT_PUBLICATION"),
  );
});

test("publication timestamps cannot predate the report or exceed five minutes of server skew", async () => {
  let stores = 0;
  let receipts = 0;
  const context = await submittedFixture({
    now: () => new Date(DEFAULT_NOW),
    contentStore: {
      async putEncryptedEnvelope() { return { cid: "encrypted" }; },
      async putPublicArtifact() { stores += 1; return { cid: "unused" }; },
    },
    publicationAnchorVerifier: {
      async verifyReportPublished() { receipts += 1; return { status: "accepted", reportSequence: 0 }; },
    },
  });
  for (const publishedAt of [
    "2026-07-28T23:59:59.999Z",
    "2026-07-29T00:05:00.001Z",
  ]) {
    await assert.rejects(
      context.service.publishReport(publicationInput({ publishedAt })),
      expectDomainCode("MALFORMED_INPUT"),
    );
  }
  assert.equal(stores, 0);
  assert.equal(receipts, 0);
  assert.equal((await context.repository.read()).posts.length, 0);
  assert.deepEqual(await context.service.listFeed("hot"), []);
});

test("real feed ignores live repository signals until the latest finalized snapshot includes them", async () => {
  let latest: SignedSignalBatchArtifact | null = null;
  const context = await publishedFixture({
    finalizedSignalReader: { async latest() { return latest; } },
  });
  await context.repository.transaction((state) => {
    state.votes.push({
      postId: context.post.id,
      walletId: "private-wallet-id",
      direction: "up",
      intentHash: "0x1",
      verificationKind: "chain",
      updatedAt: "2026-07-29T00:01:00.000Z",
    });
    state.tips.push({
      id: "tip-live",
      postId: context.post.id,
      walletId: "private-wallet-id",
      amount: "1000",
      transactionHash: "0x333",
      status: "confirmed",
      reconciled: true,
      confirmationKind: "chain",
      createdAt: "2026-07-29T00:01:00.000Z",
    });
  });

  let [post] = await context.service.listFeed();
  assert.deepEqual(
    [post.upvotes, post.downvotes, post.netVotes, post.supportScore, post.tipsOpen],
    [0, 0, 0, 0, true],
  );

  latest = {
    version: "canary-signed-signal-batch-v1",
    batch: {
      sequence: 0,
      reportCount: 1,
      previousBatchSha256: null,
      generatedAt: "2026-07-29T00:02:00.000Z",
      votes: [
        { postId: post.id, direction: "up", intentId: "up", walletAddress: "0x1", signature: ["0x1", "0x2"], chainId: "SN_SEPOLIA", updatedAt: "2026-07-29T00:01:00.000Z" },
        { postId: post.id, direction: "down", intentId: "down", walletAddress: "0x2", signature: ["0x3", "0x4"], chainId: "SN_SEPOLIA", updatedAt: "2026-07-29T00:01:01.000Z" },
      ],
      tipAggregates: [{ postId: post.id, tipBoost: 3, walletTipPoints: [1, 2], tipsOpen: false }],
    },
    attestation: { r: "0x1", s: "0x2" },
  };
  [post] = await context.service.listFeed();
  assert.deepEqual(
    [post.upvotes, post.downvotes, post.netVotes, post.supportScore, post.tipsOpen],
    [1, 1, 0, 3, false],
  );

  latest = {
    ...latest,
    batch: { ...latest.batch, reportCount: 0, votes: [], tipAggregates: [] },
  };
  [post] = await context.service.listFeed();
  assert.deepEqual(
    [post.upvotes, post.downvotes, post.netVotes, post.supportScore, post.tipsOpen],
    [0, 0, 0, 0, true],
  );
});

test("real publication retries and vote responses remain on the latest finalized totals", async () => {
  let latest: SignedSignalBatchArtifact | null = null;
  const context = await publishedFixture({
    finalizedSignalReader: { async latest() { return latest; } },
  });

  const unfinalizedVote = await context.service.vote({
    postId: context.post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "unfinalized-up",
    signature: validWalletSignature,
  });
  assert.deepEqual(
    [unfinalizedVote.upvotes, unfinalizedVote.downvotes, unfinalizedVote.netVotes],
    [0, 0, 0],
  );

  const exactRetryBeforeFinalization = await context.service.publishReport({
    reportId: context.report.id,
    artifact: context.artifact,
    artifactSha256: sha256Hex(context.artifact),
    publicationTransactionHash: "0x222",
  });
  assert.deepEqual(
    [exactRetryBeforeFinalization.upvotes, exactRetryBeforeFinalization.downvotes],
    [0, 0],
  );

  latest = {
    version: "canary-signed-signal-batch-v1",
    batch: {
      sequence: 0,
      reportCount: 1,
      previousBatchSha256: null,
      generatedAt: DEFAULT_NOW,
      votes: [{
        postId: context.post.id,
        direction: "up",
        intentId: "finalized-up",
        walletAddress: "0x999",
        signature: validWalletSignature,
        chainId: "SN_SEPOLIA",
        updatedAt: DEFAULT_NOW,
      }],
      tipAggregates: [{
        postId: context.post.id,
        tipBoost: 0,
        walletTipPoints: [],
        tipsOpen: true,
      }],
    },
    attestation: validSignature,
  };
  const exactRetryAfterFinalization = await context.service.publishReport({
    reportId: context.report.id,
    artifact: context.artifact,
    artifactSha256: sha256Hex(context.artifact),
    publicationTransactionHash: "0x222",
  });
  assert.deepEqual(
    [exactRetryAfterFinalization.upvotes, exactRetryAfterFinalization.downvotes],
    [1, 0],
  );

  const changedButUnfinalized = await context.service.vote({
    postId: context.post.id,
    walletAddress: "0x999",
    direction: "down",
    intentId: "unfinalized-down",
    signature: validWalletSignature,
  });
  assert.deepEqual(
    [changedButUnfinalized.upvotes, changedButUnfinalized.downvotes, changedButUnfinalized.netVotes],
    [1, 0, 1],
  );
});

test("demo feed exposes local artifact provenance without a chain transaction", async () => {
  let verifierCalls = 0;
  const context = await publishedFixture({
    mode: "demo",
    publicationAnchorVerifier: {
      async verifyReportPublished() {
        verifierCalls += 1;
        return { status: "accepted", reportSequence: 0 };
      },
    },
  });
  await context.repository.transaction((state) => {
    state.votes.push({
      postId: context.post.id,
      walletId: "demo-wallet",
      direction: "up",
      intentHash: "0x1",
      verificationKind: "demo",
      updatedAt: "2026-07-29T00:01:00.000Z",
    });
  });
  const [post] = await context.service.listFeed();
  assert.equal(post.publicationStatus, "demo");
  assert.equal(post.confirmationKind, "demo");
  assert.equal(post.upvotes, 1);
  assert.equal(post.releasedArtifactCid, cidV1FromSha256Hex(sha256Hex(context.artifact)));
  assert.deepEqual(post.anchor, {
    replication: "local",
    verification: "local-demo",
  });
  assert.equal("transactionHash" in post.anchor, false);
  assert.equal(verifierCalls, 0);
  assert.equal((await context.repository.read()).posts[0].releaseArtifact?.version, "canary-released-report-v1");
});

test("reader feed supports deterministic New ordering and a direct redacted post lookup", async () => {
  const { repository, service, post } = await publishedFixture();
  await repository.transaction((state) => {
    state.posts.push({
      id: "post-newer",
      reportId: "report-newer",
      organizationId: "org-1",
      publicPackage: {
        title: "Newer released report",
        summary: "A newer public summary",
        body: "A newer deliberately public body",
        evidence: [],
      },
      publicPackageCid: "sha256-public-newer",
      releaseArtifactCid: "bafkrei-newer",
      releaseArtifactReplication: "local",
      anchorTransactionHash: "0x223",
      anchorReportSequence: 1,
      publishedAt: new Date(Date.parse(post.publishedAt) + 60_000).toISOString(),
      confirmationKind: "chain",
      payoutState: "open",
      publicationStatus: "anchored",
    });
  });

  const newest = await service.listFeed("new");
  assert.deepEqual(newest.map((entry) => entry.id), ["post-newer", post.id]);

  const direct = await service.getPublicPost("post-newer");
  assert.equal(direct.id, "post-newer");
  assert.equal(direct.publicPackage.body, "A newer deliberately public body");
  assert.equal("payoutDestination" in direct, false);
  assert.equal("exactTipTotal" in direct, false);

  await assert.rejects(service.getPublicPost("post-not-found"), expectDomainCode("NOT_FOUND"));
});

test("submission keeps encrypted digest separate from the signed canonical report hash", async () => {
  const { organization, service } = await fixture();
  const envelope: CiphertextEnvelope = {
    version: "canary-envelope-v1",
    algorithm: "test",
    ephemeralPublicKey: "public",
    nonce: "nonce",
    ciphertext: "encrypted",
  };
  await assert.rejects(
    service.submitReport({
      reportId: "digest-mismatch",
      organizationId: organization.id,
      encryptedDigest: "0xdead",
      reportHash: "0x987",
      authorPublicKey: "0xabc",
      authorSignature: validSignature,
      commitmentTransactionHash: "0x111",
      envelope,
    }),
    expectDomainCode("MALFORMED_INPUT"),
  );
  const report = await service.submitReport({
    reportId: "hashes-separated",
    organizationId: organization.id,
    encryptedDigest: sha256Hex(envelope),
    reportHash: "0x987",
    authorPublicKey: "0xabc",
    authorSignature: validSignature,
    commitmentTransactionHash: "0x111",
    envelope,
  });
  assert.equal(report.encryptedDigest, sha256Hex(envelope));
  assert.equal(report.reportHash, "0x987");
  assert.notEqual(report.encryptedDigest, report.reportHash);
});

test("a confirmed commitment transaction cannot be rebound to another report", async () => {
  const { organization, service } = await fixture();
  const envelope: CiphertextEnvelope = {
    version: "canary-envelope-v1",
    algorithm: "test",
    ephemeralPublicKey: "public",
    nonce: "nonce",
    ciphertext: "ciphertext",
  };
  const input = {
    organizationId: organization.id,
    encryptedDigest: sha256Hex(envelope),
    reportHash: "0x987",
    authorPublicKey: "0xabc",
    authorSignature: validSignature,
    commitmentTransactionHash: "0x111",
    envelope,
  };
  await service.submitReport({ ...input, reportId: "report-1" });
  await assert.rejects(
    service.submitReport({ ...input, reportId: "report-2" }),
    expectDomainCode("CONFLICT"),
  );
});

test("submission rejects an invalid authorship signature before persistence", async () => {
  const { organization, service } = await fixture();
  const envelope: CiphertextEnvelope = {
    version: "canary-envelope-v1",
    algorithm: "test",
    ephemeralPublicKey: "public",
    nonce: "nonce",
    ciphertext: "encrypted",
  };
  await assert.rejects(
    service.submitReport({
      reportId: "invalid-authorship",
      organizationId: organization.id,
      encryptedDigest: sha256Hex(envelope),
      reportHash: "0x987",
      authorPublicKey: "0xabc",
      authorSignature: { r: "0x1", s: "0xbad" },
      commitmentTransactionHash: "0x111",
      envelope,
    }),
    expectDomainCode("SIGNATURE_FAILURE"),
  );
  assert.equal((await service.listReports()).length, 0);
});

test("vote create, retry, direction change, and clear adjust aggregates exactly once", async () => {
  let verifiedIntent: Parameters<WalletVoteVerifier["verify"]>[0] | undefined;
  const { service, post } = await publishedFixture({
    mode: "demo",
    walletVoteVerifier: {
      async verify(input) {
        verifiedIntent = input;
        return { kind: "chain", valid: true };
      },
    },
  });
  const first = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "vote-1",
    signature: validWalletSignature,
  });
  assert.deepEqual([first.upvotes, first.downvotes, first.netVotes], [1, 0, 1]);
  assert.deepEqual(verifiedIntent?.typedData.message, {
    postId: post.id,
    direction: "up",
    intentId: "vote-1",
  });
  assert.equal(verifiedIntent?.walletAddress, "0x999");
  assert.deepEqual(verifiedIntent?.signature, validWalletSignature);
  const retry = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "vote-1",
    signature: validWalletSignature,
  });
  assert.deepEqual([retry.upvotes, retry.downvotes, retry.netVotes], [1, 0, 1]);
  const changed = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "down",
    intentId: "vote-2",
    signature: validWalletSignature,
  });
  assert.deepEqual([changed.upvotes, changed.downvotes, changed.netVotes], [0, 1, -1]);
  const cleared = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "none",
    intentId: "vote-3",
    signature: validWalletSignature,
  });
  assert.deepEqual([cleared.upvotes, cleared.downvotes, cleared.netVotes], [0, 0, 0]);
});

test("equivalent wallet address encodings dedupe to one vote with a canonical voter address", async () => {
  const { repository, service, post } = await publishedFixture({ mode: "demo" });
  const first = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "encoding-1",
    signature: validWalletSignature,
  });
  assert.deepEqual([first.upvotes, first.downvotes], [1, 0]);
  const padded = await service.vote({
    postId: post.id,
    walletAddress: "0x0999",
    direction: "down",
    intentId: "encoding-2",
    signature: validWalletSignature,
  });
  assert.deepEqual([padded.upvotes, padded.downvotes], [0, 1]);
  const uppercase = await service.vote({
    postId: post.id,
    walletAddress: "0X0999",
    direction: "up",
    intentId: "encoding-3",
    signature: validWalletSignature,
  });
  assert.deepEqual([uppercase.upvotes, uppercase.downvotes], [1, 0]);
  const votes = (await repository.read()).votes.filter((vote) => vote.postId === post.id);
  assert.equal(votes.length, 1);
  assert.equal(votes[0].voterAddress, "0x999");
  await assert.rejects(
    service.vote({
      postId: post.id,
      walletAddress: "0x0",
      direction: "up",
      intentId: "encoding-4",
      signature: validWalletSignature,
    }),
    expectDomainCode("MALFORMED_INPUT"),
  );
});

test("a legacy vote row with a padded voter address encoding cannot fork into a duplicate normalized voter", async () => {
  const { repository, service, post } = await publishedFixture({ mode: "demo" });
  await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "fork-1",
    signature: validWalletSignature,
  });
  await repository.transaction((state) => {
    state.votes[0].voterAddress = "0x0999";
    state.votes[0].walletId = "legacy-hmac-of-padded-address";
  });
  await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "down",
    intentId: "fork-2",
    signature: validWalletSignature,
  });
  const votes = (await repository.read()).votes.filter((vote) => vote.postId === post.id);
  assert.equal(votes.length, 1);
  assert.equal(votes[0].voterAddress, "0x999");
  assert.equal(votes[0].direction, "down");
});

test("verified vote inserts and updates persist defensively copied public proofs from the configured chain", async () => {
  let verifiedIntent: Parameters<WalletVoteVerifier["verify"]>[0] | undefined;
  const { directory, organization, repository, service, post } = await publishedFixture({
    walletVoteVerifier: {
      async verify(input) {
        verifiedIntent = input;
        return { kind: "chain", valid: true };
      },
    },
  });
  const insertSignature = ["0x11", "0x12"];
  const inputWithUntrustedChainId = {
    postId: post.id,
    walletAddress: "0x999",
    direction: "up" as const,
    intentId: "proof-insert",
    signature: insertSignature,
    chainId: "SN_MAIN",
  };

  const insertVote = service.vote(inputWithUntrustedChainId);
  insertSignature[0] = "0xmutated-after-insert";
  await insertVote;

  let persisted = (await repository.read()).votes[0];
  assert.equal(persisted.voterAddress, "0x999");
  assert.equal(persisted.intentId, "proof-insert");
  assert.deepEqual(persisted.signature, ["0x11", "0x12"]);
  assert.equal(persisted.chainId, "SN_SEPOLIA");
  assert.notEqual(persisted.walletId, "0x999");
  assert.equal(
    (verifiedIntent?.typedData.domain as { chainId?: unknown } | undefined)?.chainId,
    "SN_SEPOLIA",
  );

  const updateSignature = ["0x21", "0x22"];
  const updateVote = service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "down",
    intentId: "proof-update",
    signature: updateSignature,
  });
  updateSignature[1] = "0xmutated-after-update";
  await updateVote;

  persisted = (await repository.read()).votes[0];
  assert.equal(persisted.direction, "down");
  assert.equal(persisted.voterAddress, "0x999");
  assert.equal(persisted.intentId, "proof-update");
  assert.deepEqual(persisted.signature, ["0x21", "0x22"]);
  assert.equal(persisted.chainId, "SN_SEPOLIA");

  await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "none",
    intentId: "proof-clear",
    signature: ["0x31", "0x32"],
  });

  const reopenedRepository = new FileRepository(path.join(directory, "canary.json"), organization);
  const roundTripped = (await reopenedRepository.read()).votes[0];
  assert.equal(roundTripped.direction, "none");
  assert.equal(roundTripped.voterAddress, "0x999");
  assert.equal(roundTripped.intentId, "proof-clear");
  assert.deepEqual(roundTripped.signature, ["0x31", "0x32"]);
  assert.equal(roundTripped.chainId, "SN_SEPOLIA");
});

test("an idempotent verified retry backfills and refreshes legacy vote proofs without changing aggregates", async () => {
  const { repository, service, post } = await publishedFixture({ mode: "demo" });
  await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "legacy-proof",
    signature: ["0x1", "0x2"],
  });
  const walletId = (await repository.read()).votes[0].walletId;
  await repository.transaction((state) => {
    const legacy = state.votes[0] as typeof state.votes[number] & {
      voterAddress?: string;
      intentId?: string;
      signature?: string[];
      chainId?: string;
    };
    legacy.voterAddress = "0xstale";
    legacy.intentId = "stale-proof";
    legacy.signature = ["0xdead", "0xbeef"];
    delete legacy.chainId;
  });

  const backfilled = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "legacy-proof",
    signature: ["0x3", "0x4"],
  });
  assert.deepEqual([backfilled.upvotes, backfilled.downvotes, backfilled.netVotes], [1, 0, 1]);

  let state = await repository.read();
  assert.equal(state.votes.length, 1);
  assert.equal(state.votes[0].walletId, walletId);
  assert.equal(state.votes[0].voterAddress, "0x999");
  assert.equal(state.votes[0].intentId, "legacy-proof");
  assert.deepEqual(state.votes[0].signature, ["0x3", "0x4"]);
  assert.equal(state.votes[0].chainId, "SN_SEPOLIA");

  const refreshedSignature = ["0x5", "0x6"];
  const refreshVote = service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "legacy-proof",
    signature: refreshedSignature,
  });
  refreshedSignature[0] = "0xmutated-after-retry";
  const refreshed = await refreshVote;
  assert.deepEqual([refreshed.upvotes, refreshed.downvotes, refreshed.netVotes], [1, 0, 1]);

  state = await repository.read();
  assert.equal(state.votes.length, 1);
  assert.deepEqual(state.votes[0].signature, ["0x5", "0x6"]);
});

test("an invalid wallet verification persists no vote proof", async () => {
  const { repository, service, post } = await publishedFixture({
    walletVoteVerifier: {
      async verify() {
        return { kind: "chain", valid: false };
      },
    },
  });

  await assert.rejects(
    service.vote({
      postId: post.id,
      walletAddress: "0x999",
      direction: "up",
      intentId: "invalid-proof",
      signature: ["0x1", "0x2"],
    }),
    expectDomainCode("SIGNATURE_FAILURE"),
  );
  assert.equal((await repository.read()).votes.length, 0);
});

test("pending and failed real posts reject public actions before verification or persistence", async () => {
  let walletVerificationCalls = 0;
  let reconciliationCalls = 0;
  const { repository, service, post } = await publishedFixture({
    walletVoteVerifier: {
      async verify() {
        walletVerificationCalls += 1;
        return { kind: "chain", valid: true };
      },
    },
    reconciler: {
      async reconcile() {
        reconciliationCalls += 1;
        return { kind: "chain", transactionStatus: "confirmed", reconciled: true };
      },
    },
  });

  for (const publicationStatus of ["pending", "failed"] as const) {
    await repository.transaction((state) => {
      state.posts[0].publicationStatus = publicationStatus;
    });
    await assert.rejects(
      service.vote({
        postId: post.id,
        walletAddress: "0x999",
        direction: "up",
        intentId: `${publicationStatus}-vote`,
        signature: validWalletSignature,
      }),
      expectDomainCode("NOT_FOUND"),
    );
    await assert.rejects(
      service.tip({
        postId: post.id,
        payerWalletAddress: "0x888",
        amount: "100",
        transactionHash: publicationStatus === "pending" ? "0x301" : "0x302",
      }),
      expectDomainCode("NOT_FOUND"),
    );
    await assert.rejects(
      service.createChallenge(post.id),
      expectDomainCode("NOT_FOUND"),
    );
  }

  const state = await repository.read();
  assert.equal(walletVerificationCalls, 0);
  assert.equal(reconciliationCalls, 0);
  assert.equal(state.votes.length, 0);
  assert.equal(state.tips.length, 0);
  assert.equal(state.challenges.length, 0);
});

test("claim and payout recheck actionability before consuming or reconciling", async () => {
  let reconciliationCalls = 0;
  const { repository, service, post, report } = await publishedFixture({
    reconciler: {
      async reconcile() {
        reconciliationCalls += 1;
        return { kind: "chain", transactionStatus: "confirmed", reconciled: true };
      },
    },
  });
  await service.tip({
    postId: post.id,
    payerWalletAddress: "0x888",
    amount: "100",
    transactionHash: "0x303",
  });
  const challenge = await service.createChallenge(post.id);
  await repository.transaction((state) => {
    state.posts[0].publicationStatus = "pending";
  });

  await assert.rejects(
    service.claim({
      postId: post.id,
      challengeId: challenge.id,
      reportHash: report.reportHash,
      authorPublicKey: report.authorPublicKey,
      signature: validSignature,
    }),
    expectDomainCode("NOT_FOUND"),
  );
  assert.equal((await repository.read()).challenges[0].status, "active");

  await repository.transaction((state) => {
    state.posts[0].publicationStatus = "anchored";
  });
  const claim = await service.claim({
    postId: post.id,
    challengeId: challenge.id,
    reportHash: report.reportHash,
    authorPublicKey: report.authorPublicKey,
    signature: validSignature,
  });
  await repository.transaction((state) => {
    state.posts[0].publicationStatus = "failed";
  });

  await assert.rejects(
    service.payout({
      postId: post.id,
      claimToken: claim.claimToken,
      rewardAddress: "0x777",
      transactionHash: "0x304",
    }),
    expectDomainCode("NOT_FOUND"),
  );
  const state = await repository.read();
  assert.equal(reconciliationCalls, 1, "only the prerequisite anchored tip reconciles");
  assert.equal(state.payouts.length, 0);
  assert.equal(state.posts[0].payoutState, "open");
});

test("demo services reject an anchored post before wallet verification", async () => {
  let walletVerificationCalls = 0;
  const { repository, service, post } = await publishedFixture({
    mode: "demo",
    walletVoteVerifier: {
      async verify() {
        walletVerificationCalls += 1;
        return { kind: "chain", valid: true };
      },
    },
  });
  await repository.transaction((state) => {
    state.posts[0].publicationStatus = "anchored";
  });

  await assert.rejects(
    service.vote({
      postId: post.id,
      walletAddress: "0x999",
      direction: "up",
      intentId: "wrong-mode-vote",
      signature: validWalletSignature,
    }),
    expectDomainCode("NOT_FOUND"),
  );
  assert.equal(walletVerificationCalls, 0);
  assert.equal((await repository.read()).votes.length, 0);
});

test("claim challenges reject modified bindings, expiry, cancellation, and replay", async () => {
  let now = new Date("2026-07-25T12:00:00.000Z");
  const { service, post, report } = await publishedFixture({ now: () => now });

  const modified = await service.createChallenge(post.id);
  await assert.rejects(
    service.claim({
      postId: post.id,
      challengeId: modified.id,
      reportHash: "0xdead",
      authorPublicKey: "0xabc",
      signature: validSignature,
    }),
    expectDomainCode("SIGNATURE_FAILURE"),
  );
  await assert.rejects(
    service.claim({
      postId: post.id,
      challengeId: modified.id,
      reportHash: report.reportHash,
      authorPublicKey: "0xbad",
      signature: validSignature,
    }),
    expectDomainCode("SIGNATURE_FAILURE"),
  );

  const cancelled = await service.createChallenge(post.id);
  await service.cancelChallenge(cancelled.id);
  await assert.rejects(
    service.claim({
      postId: post.id,
      challengeId: cancelled.id,
      reportHash: report.reportHash,
      authorPublicKey: "0xabc",
      signature: validSignature,
    }),
    expectDomainCode("CONFLICT"),
  );

  const expired = await service.createChallenge(post.id);
  now = new Date("2026-07-25T12:10:00.001Z");
  await assert.rejects(
    service.claim({
      postId: post.id,
      challengeId: expired.id,
      reportHash: report.reportHash,
      authorPublicKey: "0xabc",
      signature: validSignature,
    }),
    expectDomainCode("CHALLENGE_EXPIRED"),
  );

  now = new Date("2026-07-25T12:11:00.000Z");
  const valid = await service.createChallenge(post.id);
  const claim = await service.claim({
    postId: post.id,
    challengeId: valid.id,
    reportHash: report.reportHash,
    authorPublicKey: "0xabc",
    signature: validSignature,
  });
  assert.ok(claim.claimToken.length > 40);
  await assert.rejects(
    service.claim({
      postId: post.id,
      challengeId: valid.id,
      reportHash: report.reportHash,
      authorPublicKey: "0xabc",
      signature: validSignature,
    }),
    expectDomainCode("CHALLENGE_CONSUMED"),
  );
});

test("public DTOs redact voter, tip, payout, destination, and secret fields", async () => {
  const { service, repository, post, report } = await publishedFixture();
  const voteResponse = await service.vote({
    postId: post.id,
    walletAddress: "0x999",
    direction: "up",
    intentId: "redaction-vote",
    signature: validWalletSignature,
  });
  await service.tip({
    postId: post.id,
    payerWalletAddress: "0x888",
    amount: "100",
    transactionHash: "0x222",
  });
  await repository.transaction((state) => {
    state.tips.push(
      {
        id: "failed-tip",
        postId: post.id,
        walletId: "internal-failed-wallet-hmac",
        amount: "900",
        transactionHash: "0x224",
        status: "failed",
        reconciled: false,
        confirmationKind: "chain",
        createdAt: "2026-07-25T00:00:00.000Z",
      },
      {
        id: "unreconciled-tip",
        postId: post.id,
        walletId: "internal-unreconciled-wallet-hmac",
        amount: "800",
        transactionHash: "0x225",
        status: "confirmed",
        reconciled: false,
        confirmationKind: "chain",
        createdAt: "2026-07-25T00:00:00.000Z",
      },
    );
  });
  const challenge = await service.createChallenge(post.id);
  const claim = await service.claim({
    postId: post.id,
    challengeId: challenge.id,
    reportHash: report.reportHash,
    authorPublicKey: "0xabc",
    signature: validSignature,
  });
  assert.deepEqual(claim.payout, {
    tokenAddress: "0x555",
    tokenSymbol: "TST",
    amount: "100",
  });
  await service.payout({
    postId: post.id,
    claimToken: claim.claimToken,
    rewardAddress: "0x777",
    transactionHash: "0x333",
  });

  const publicJson = JSON.stringify({
    feed: await service.listFeed(),
    post: await service.getPublicPost(post.id),
    vote: voteResponse,
  });
  for (const forbidden of [
    "walletId",
    '"voterAddress"',
    '"intentId"',
    '"signature"',
    '"chainId"',
    "claimToken",
    "rewardAddress",
    "0x777",
    "0x888",
    "0x999",
    '"amount"',
    "failed-tip",
    "unreconciled-tip",
  ]) {
    assert.equal(publicJson.includes(forbidden), false, forbidden);
  }
  const persisted = JSON.stringify(await repository.read());
  assert.equal(persisted.includes("0x777"), false, "reward destination must not persist");
  assert.equal(persisted.includes("test-secret-with"), false, "server secret must not persist");
});

test("first concurrent confirmed payout wins, retries are idempotent, and tips close", async () => {
  const delayedReconciler: Strk20Reconciler = {
    async reconcile(input) {
      if (input.action === "payout") await new Promise((resolve) => setTimeout(resolve, 25));
      return { kind: "chain", transactionStatus: "confirmed", reconciled: true };
    },
  };
  const { service, post, report } = await publishedFixture({ reconciler: delayedReconciler });
  await service.tip({
    postId: post.id,
    payerWalletAddress: "0x888",
    amount: "100",
    transactionHash: "0x222",
  });
  const challenge = await service.createChallenge(post.id);
  const claim = await service.claim({
    postId: post.id,
    challengeId: challenge.id,
    reportHash: report.reportHash,
    authorPublicKey: "0xabc",
    signature: validSignature,
  });
  const results = await Promise.allSettled([
    service.payout({ postId: post.id, claimToken: claim.claimToken, rewardAddress: "0x777", transactionHash: "0x333" }),
    service.payout({ postId: post.id, claimToken: claim.claimToken, rewardAddress: "0x777", transactionHash: "0x444" }),
  ]);
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(results.filter((result) => result.status === "rejected").length, 1);
  const winnerHash = results[0].status === "fulfilled" ? "0x333" : "0x444";
  const retry = await service.payout({
    postId: post.id,
    claimToken: claim.claimToken,
    rewardAddress: "0x777",
    transactionHash: winnerHash,
  });
  assert.equal(retry.status, "confirmed");
  await assert.rejects(
    service.tip({
      postId: post.id,
      payerWalletAddress: "0x888",
      amount: "100",
      transactionHash: "0x555",
    }),
    expectDomainCode("TIPS_CLOSED"),
  );
});

test("separate temporary repositories do not share records", async () => {
  const first = await publishedFixture();
  const second = await fixture();
  assert.equal((await first.service.listReports()).length, 1);
  assert.equal((await second.service.listReports()).length, 0);
  assert.equal((await second.service.listFeed()).length, 0);
});
