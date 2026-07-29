import assert from "node:assert/strict";
import test from "node:test";
import { addrSTRK } from "@/utils/constants";
import {
  canaryApi,
  confirmsIrreversibleRelease,
  publicReportPayload,
  resolveRewardTokenAddress,
} from "./api";

test("zero or empty reward token sentinels fall back to STRK", () => {
  assert.equal(resolveRewardTokenAddress(""), addrSTRK);
  assert.equal(resolveRewardTokenAddress("0x0"), addrSTRK);
  assert.equal(resolveRewardTokenAddress("0x000000000000"), addrSTRK);
  assert.equal(resolveRewardTokenAddress("0x555"), "0x555");
  assert.equal(resolveRewardTokenAddress(addrSTRK), addrSTRK);
});

test("public release confirmation is fail-closed", () => {
  assert.equal(confirmsIrreversibleRelease("PUBLISH", true), true);
  assert.equal(confirmsIrreversibleRelease("publish", true), true);
  assert.equal(confirmsIrreversibleRelease("PUBLISH", false), false);
  assert.equal(confirmsIrreversibleRelease("release", true), false);
});

test("report submission payload omits plaintext and every receipt secret", () => {
  const payload = publicReportPayload({
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    encryptedDigest: "0x234",
    authorPublicKey: "0x456",
    authorSignature: { r: "0x1", s: "0x2" },
    commitmentTransactionHash: "0x789",
    envelope: {
      version: "canary-envelope-v1",
      algorithm: "RSA-OAEP-256+A256GCM",
      ephemeralPublicKey: "wrapped-key",
      nonce: "nonce",
      ciphertext: "ciphertext",
    },
  });
  const encoded = JSON.stringify(payload);
  for (const forbidden of ["plaintext", "password", "authorSecret", "privateKey", "receipt"]) {
    assert.equal(encoded.includes(forbidden), false, `payload must omit ${forbidden}`);
  }
  assert.deepEqual(Object.keys(payload).sort(), [
    "authorPublicKey",
    "authorSignature",
    "commitmentTransactionHash",
    "encryptedDigest",
    "envelope",
    "organizationId",
    "reportHash",
    "reportId",
  ]);
});

test("publication client posts the complete immutable artifact, digest, and transaction hash", async () => {
  const originalFetch = globalThis.fetch;
  const artifact = {
    version: "canary-released-report-v1" as const,
    postId: "post-1",
    reportId: "report-1",
    organizationId: "org-1",
    reportHash: "0x123",
    authorPublicKey: "0x456",
    releaseSignature: { r: "0x1", s: "0x2" },
    publishedAt: "2026-07-29T00:00:00.000Z",
    confirmationKind: "chain" as const,
    publicPackage: { title: "Released", summary: "Summary", body: "Body", evidence: [] },
  };
  const payload = {
    artifact,
    artifactSha256: `0x${"11".repeat(32)}`,
    publicationTransactionHash: "0xabc",
  };
  try {
    globalThis.fetch = (async (input, init) => {
      assert.equal(input, "/api/reports/report-1/publish");
      assert.equal(init?.method, "POST");
      assert.deepEqual(JSON.parse(String(init?.body)), payload);
      return new Response(JSON.stringify({
        id: "post-1",
        reportId: "report-1",
        organizationId: "org-1",
        publicPackage: artifact.publicPackage,
        publishedAt: artifact.publishedAt,
        upvotes: 0,
        downvotes: 0,
        netVotes: 0,
        supportScore: 0,
        hotScore: 1,
        tipsOpen: true,
        publicationStatus: "anchored",
        releasedArtifactCid: "bafkrei-public-artifact",
        anchor: {
          transactionHash: "0xabc",
          replication: "replicated",
          verification: "anchored",
        },
      }), { status: 201, headers: { "content-type": "application/json" } });
    }) as typeof fetch;

    const post = await canaryApi.publishReport("report-1", payload);
    assert.equal(post.id, "post-1");
    assert.equal(post.publicationStatus, "anchored");
    assert.equal(post.releasedArtifactCid, "bafkrei-public-artifact");
    assert.deepEqual(post.anchor, {
      transactionHash: "0xabc",
      replication: "replicated",
      verification: "anchored",
    });
  } finally {
    globalThis.fetch = originalFetch;
  }
});
