import assert from "node:assert/strict";
import test from "node:test";
import {
  createPublicationRetry,
  executePublicationRetry,
} from "./flow";
import { canonicalJson, sha256CanonicalJson } from "./crypto";
import {
  clearPublicationRetry,
  discoverPublicationRecoveries,
  persistPublicationRetry,
  publicationRetryIndexStorageKey,
  publicationRetryStorageKey,
  recordPublicationSubmission,
  resumeSubmittedPublicationRecoveries,
  restorePublicationRetry,
  type PublicationRecoveryBinding,
} from "./publication-recovery";

class MemoryStorage {
  readonly values = new Map<string, string>();

  setItem(key: string, value: string) {
    this.values.set(key, value);
  }

  getItem(key: string) {
    return this.values.get(key) ?? null;
  }

  removeItem(key: string) {
    this.values.delete(key);
  }
}

const binding: PublicationRecoveryBinding = {
  reportId: "report-1",
  organizationId: "org-1",
  reportHash: "0x123",
  authorPublicKey: "0x456",
  confirmationKind: "chain",
};

async function retryFixture() {
  return createPublicationRetry({
    ...binding,
    releaseSignature: { r: "0x1", s: "0x2" },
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
}

test("publication recovery writes a versioned canonical record before wallet use", async () => {
  const storage = new MemoryStorage();
  const retry = await retryFixture();

  await persistPublicationRetry(binding, retry, storage);

  const raw = storage.getItem(publicationRetryStorageKey(binding.reportId));
  assert.ok(raw);
  assert.equal(raw, `{"reportId":"report-1","retry":{"artifact":{"authorPublicKey":"0x456","confirmationKind":"chain","organizationId":"org-1","postId":"client-post-id","publicPackage":{"body":"Public body","evidence":[],"summary":"Summary","title":"Released report"},"publishedAt":"2026-07-29T00:00:00.000Z","releaseSignature":{"r":"0x1","s":"0x2"},"reportHash":"0x123","reportId":"report-1","version":"canary-released-report-v1"},"artifactSha256":"${retry.artifactSha256}"},"version":"canary-publication-retry-v1"}`);
  assert.equal(
    storage.getItem(publicationRetryIndexStorageKey()),
    '{"reportIds":["report-1"],"version":"canary-publication-retry-index-v1"}',
  );
});

test("reload after wallet submission restores the exact transaction and skips a second wallet call", async () => {
  const storage = new MemoryStorage();
  const retry = await retryFixture();
  await persistPublicationRetry(binding, retry, storage);
  const submitted = await recordPublicationSubmission(
    binding,
    retry,
    "0x0abc",
    storage,
  );

  const restored = await restorePublicationRetry(binding, storage);
  assert.deepEqual(restored, submitted);
  let walletCalls = 0;
  const result = await executePublicationRetry(restored!, {
    anchor: async () => {
      walletCalls += 1;
      return "0xmust-not-run";
    },
    publish: async (payload) => {
      assert.deepEqual(payload.artifact, retry.artifact);
      assert.equal(payload.artifactSha256, retry.artifactSha256);
      assert.equal(payload.publicationTransactionHash, "0x0abc");
      return { publicationStatus: "anchored" as const };
    },
  });

  assert.equal(result.ok, true);
  assert.equal(walletCalls, 0);
});

test("fresh-session resume discovers a submitted retry and posts exact payload without wallet or receipt state", async () => {
  const storage = new MemoryStorage();
  const retry = await retryFixture();
  const submitted = await recordPublicationSubmission(
    binding,
    retry,
    "0x0abc",
    storage,
  );
  assert.deepEqual(await discoverPublicationRecoveries(storage), [
    { binding, retry: submitted },
  ]);

  const resumed = await resumeSubmittedPublicationRecoveries(
    storage,
    async (reportId, payload) => {
      assert.equal(reportId, binding.reportId);
      assert.deepEqual(payload.artifact, retry.artifact);
      assert.equal(payload.artifactSha256, retry.artifactSha256);
      assert.equal(payload.publicationTransactionHash, "0x0abc");
      return { publicationStatus: "anchored" as const, id: retry.artifact.postId };
    },
  );

  assert.deepEqual(resumed, [{ publicationStatus: "anchored", id: "client-post-id" }]);
  assert.equal(storage.getItem(publicationRetryStorageKey(binding.reportId)), null);
  assert.equal(storage.getItem(publicationRetryIndexStorageKey()), null);
});

test("publication recovery fails closed on malformed or mismatched report state", async () => {
  const storage = new MemoryStorage();
  const retry = await retryFixture();
  await persistPublicationRetry(binding, retry, storage);

  await assert.rejects(
    restorePublicationRetry({ ...binding, reportHash: "0x999" }, storage),
    /does not match the current report/i,
  );

  const malformedArtifact = { ...retry.artifact, postId: "invalid post id with spaces" };
  const malformedRetry = {
    artifact: malformedArtifact,
    artifactSha256: await sha256CanonicalJson(malformedArtifact),
  };
  storage.setItem(
    publicationRetryStorageKey(binding.reportId),
    canonicalJson({
      version: "canary-publication-retry-v1",
      reportId: binding.reportId,
      retry: malformedRetry,
    }),
  );
  await assert.rejects(
    restorePublicationRetry(binding, storage),
    /malformed publication recovery/i,
  );

  storage.setItem(
    publicationRetryStorageKey(binding.reportId),
    JSON.stringify({ version: "canary-publication-retry-v1", reportId: binding.reportId, retry: {} }),
  );
  await assert.rejects(
    restorePublicationRetry(binding, storage),
    /malformed publication recovery/i,
  );

  storage.setItem(publicationRetryIndexStorageKey(), "not-json");
  await assert.rejects(
    discoverPublicationRecoveries(storage),
    /malformed publication recovery index/i,
  );
});

test("canonical completion clears only the selected report recovery record", async () => {
  const storage = new MemoryStorage();
  const retry = await retryFixture();
  await persistPublicationRetry(binding, retry, storage);
  storage.setItem(publicationRetryStorageKey("report-2"), "unrelated");

  clearPublicationRetry(binding.reportId, storage);

  assert.equal(storage.getItem(publicationRetryStorageKey(binding.reportId)), null);
  assert.equal(storage.getItem(publicationRetryStorageKey("report-2")), "unrelated");
  assert.equal(storage.getItem(publicationRetryIndexStorageKey()), null);
});
