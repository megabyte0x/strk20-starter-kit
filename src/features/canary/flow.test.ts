import assert from "node:assert/strict";
import test from "node:test";
import { sha256Hex } from "@/domain/canonical";
import {
  createPublicationRetry,
  executePublicationRetry,
  transition,
} from "./flow";

test("major flow transitions preserve pending, failure, recovery, and success states", () => {
  const idle = { step: "submit" as const, status: "idle" as const, message: "" };
  const pending = transition(idle, { type: "start", message: "Encrypting" });
  assert.equal(pending.status, "pending");
  const failed = transition(pending, { type: "fail", message: "Submission failed" });
  assert.deepEqual(failed, { step: "submit", status: "error", message: "Submission failed" });
  const retry = transition(failed, { type: "start", message: "Retrying" });
  assert.equal(retry.status, "pending");
  const success = transition(retry, { type: "succeed", step: "receipt", message: "Confirmed" });
  assert.deepEqual(success, { step: "receipt", status: "success", message: "Confirmed" });
});

test("publication retry fixes the client ID, timestamp, artifact, and digest before anchoring", async () => {
  let ids = 0;
  let times = 0;
  let hashes = 0;
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: {
      title: "Released report",
      summary: "Summary",
      body: "Public body",
      evidence: [],
    },
  }, {
    randomUUID: () => {
      ids += 1;
      return "client-post-id";
    },
    now: () => {
      times += 1;
      return new Date("2026-07-29T00:00:00.000Z");
    },
    sha256Canonical: async (value) => {
      hashes += 1;
      return sha256Hex(value);
    },
  });

  assert.equal(ids, 1);
  assert.equal(times, 1);
  assert.equal(hashes, 1);
  assert.equal(retry.artifact.postId, "client-post-id");
  assert.equal(retry.artifact.publishedAt, "2026-07-29T00:00:00.000Z");
  assert.match(retry.artifactSha256, /^0x[0-9a-f]{64}$/);
  assert.equal(retry.artifactSha256, sha256Hex(retry.artifact));
  assert.equal(retry.acceptedTransactionHash, undefined);
});

test("an accepted anchor is retained across a failed POST and a retry makes no second wallet call", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: {
      title: "Released report",
      summary: "Summary",
      body: "Public body",
      evidence: [],
    },
  }, {
    randomUUID: () => "client-post-id",
    now: () => new Date("2026-07-29T00:00:00.000Z"),
  });
  let walletCalls = 0;
  let postCalls = 0;
  const anchor = async () => {
    walletCalls += 1;
    return "0xabc";
  };
  const first = await executePublicationRetry(retry, {
    anchor,
    publish: async () => {
      postCalls += 1;
      throw new Error("HTTP unavailable");
    },
  });
  assert.equal(first.ok, false);
  assert.equal(first.retry.acceptedTransactionHash, "0xabc");
  assert.equal(first.retry.artifact, retry.artifact);

  const second = await executePublicationRetry(first.retry, {
    anchor,
    publish: async (payload) => {
      postCalls += 1;
      assert.equal(payload.artifact, retry.artifact);
      assert.equal(payload.artifactSha256, retry.artifactSha256);
      assert.equal(payload.publicationTransactionHash, "0xabc");
      return { id: "client-post-id" };
    },
  });

  assert.equal(second.ok, true);
  assert.equal(walletCalls, 1);
  assert.equal(postCalls, 2);
});

test("a known pending transaction is server-rechecked without a second wallet submission and clears only after failure", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  }, {
    randomUUID: () => "client-post-id",
    now: () => new Date("2026-07-29T00:00:00.000Z"),
  });
  let walletCalls = 0;
  const delayed = await executePublicationRetry(retry, {
    anchor: async () => {
      walletCalls += 1;
      throw Object.assign(new Error("confirmation delayed"), { transactionHash: "0xabc" });
    },
    publish: async () => {
      throw new Error("must not POST until a transaction hash is known");
    },
  });
  assert.equal(delayed.ok, false);
  assert.equal(delayed.retry.pendingTransactionHash, "0xabc");

  let postedHash: string | undefined;
  const pending = await executePublicationRetry(delayed.retry, {
    anchor: async () => {
      walletCalls += 1;
      return "0xshould-not-run";
    },
    publish: async (payload) => {
      postedHash = payload.publicationTransactionHash;
      return { publicationStatus: "pending" as const };
    },
  });
  assert.equal(pending.ok, true);
  assert.equal(postedHash, "0xabc");
  assert.equal(pending.retry.pendingTransactionHash, "0xabc");
  assert.equal(walletCalls, 1);

  const failed = await executePublicationRetry(pending.retry, {
    anchor: async () => {
      walletCalls += 1;
      return "0xshould-not-run";
    },
    publish: async () => ({
      publicationStatus: "failed" as const,
      publicationRetryable: true,
    }),
  });
  assert.equal(failed.ok, true);
  assert.equal(failed.retry.pendingTransactionHash, undefined);
  assert.equal(failed.retry.acceptedTransactionHash, undefined);
  assert.equal(walletCalls, 1);

  const resubmitted = await executePublicationRetry(failed.retry, {
    anchor: async (candidate) => {
      walletCalls += 1;
      assert.equal(candidate.artifact, retry.artifact);
      assert.equal(candidate.artifactSha256, retry.artifactSha256);
      return "0xdef";
    },
    publish: async () => ({ publicationStatus: "anchored" as const }),
  });
  assert.equal(resubmitted.ok, true);
  assert.equal(resubmitted.retry.acceptedTransactionHash, "0xdef");
  assert.equal(walletCalls, 2);
});

test("a wallet-confirmed reverted anchor permits resubmission without changing the artifact", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  }, {
    randomUUID: () => "client-post-id",
    now: () => new Date("2026-07-29T00:00:00.000Z"),
  });
  const reverted = await executePublicationRetry(retry, {
    anchor: async () => {
      throw Object.assign(new Error("reverted"), {
        code: "reverted",
        transactionHash: "0xbad",
      });
    },
    publish: async () => ({ publicationStatus: "failed" as const }),
  });
  assert.equal(reverted.ok, false);
  assert.equal(reverted.retry.pendingTransactionHash, undefined);
  assert.equal(reverted.retry.artifact, retry.artifact);
});

test("a terminal server anchor failure retains its transaction and never requests another wallet action", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  });
  let walletCalls = 0;
  let postCalls = 0;
  const first = await executePublicationRetry(retry, {
    anchor: async () => { walletCalls += 1; return "0xterminal"; },
    publish: async () => {
      postCalls += 1;
      return { publicationStatus: "failed" as const, publicationRetryable: false };
    },
  });
  assert.equal(first.ok, true);
  assert.equal(first.retry.blockedReason, "terminal_anchor");
  assert.equal(first.retry.acceptedTransactionHash, "0xterminal");

  const second = await executePublicationRetry(first.retry, {
    anchor: async () => { walletCalls += 1; return "0xmust-not-run"; },
    publish: async () => { postCalls += 1; return { publicationStatus: "anchored" as const }; },
  });
  assert.equal(second.ok, false);
  assert.equal(walletCalls, 1);
  assert.equal(postCalls, 1);
});

test("an ambiguous wallet failure without a transaction hash blocks resubmission", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  });
  let walletCalls = 0;
  const first = await executePublicationRetry(retry, {
    anchor: async () => {
      walletCalls += 1;
      throw Object.assign(new Error("wallet response channel closed"), {
        code: "submission_unknown",
      });
    },
    publish: async () => { throw new Error("must not publish without a hash"); },
  });
  assert.equal(first.ok, false);
  assert.equal(first.retry.blockedReason, "unknown_submission");

  const second = await executePublicationRetry(first.retry, {
    anchor: async () => { walletCalls += 1; return "0xmust-not-run"; },
    publish: async () => ({ publicationStatus: "anchored" as const }),
  });
  assert.equal(second.ok, false);
  assert.equal(walletCalls, 1);
});

test("an unrecognized no-hash wallet error blocks every future wallet request", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  });
  let walletCalls = 0;
  const first = await executePublicationRetry(retry, {
    anchor: async () => {
      walletCalls += 1;
      throw Object.assign(new Error("new wallet failure"), {
        code: "SOME_NEW_WALLET_ERROR",
      });
    },
    publish: async () => { throw new Error("must not publish without a hash"); },
  });
  assert.equal(first.ok, false);
  assert.equal(first.retry.blockedReason, "unknown_submission");

  const second = await executePublicationRetry(first.retry, {
    anchor: async () => { walletCalls += 1; return "0xmust-not-run"; },
    publish: async () => ({ publicationStatus: "anchored" as const }),
  });
  assert.equal(second.ok, false);
  assert.equal(walletCalls, 1);
});

test("a known preflight failure may retry after wallet configuration is corrected", async () => {
  const retry = await createPublicationRetry({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    confirmationKind: "chain",
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  });
  let walletCalls = 0;
  const preflight = await executePublicationRetry(retry, {
    anchor: async () => {
      walletCalls += 1;
      throw Object.assign(new Error("connect wallet"), { code: "known_not_submitted" });
    },
    publish: async () => { throw new Error("must not publish without a hash"); },
  });
  assert.equal(preflight.ok, false);
  assert.equal(preflight.retry.blockedReason, undefined);

  const corrected = await executePublicationRetry(preflight.retry, {
    anchor: async () => { walletCalls += 1; return "0xabc"; },
    publish: async () => ({ publicationStatus: "anchored" as const }),
  });
  assert.equal(corrected.ok, true);
  assert.equal(walletCalls, 2);
});
