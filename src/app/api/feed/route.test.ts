import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import type { DatabaseState, Organization } from "@/domain/types";
import { createCanaryService } from "@/server/container";
import { createFeedHandler, createPostHandler } from "@/server/reader-route-handlers";
import { GET } from "./route";

test("reader feed rejects unsupported ordering instead of silently changing the API contract", async () => {
  const response = await GET(new Request("http://canary.test/api/feed?sort=controversial"));
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), {
    error: {
      code: "MALFORMED_INPUT",
      message: "sort must be hot or new",
      details: { field: "sort" },
    },
  });
});

test("real feed and direct post routes expose anchored provenance while redacting voter proofs", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-feed-route-"));
  const organization: Organization = {
    id: "canary-demo-org",
    name: "Canary Demo Organization",
    slug: "canary-demo",
    encryptionPublicKey: "0x123",
    rewardTokenAddress: "0x555",
    rewardTokenSymbol: "TST",
    minimumTip: "100",
    active: true,
    createdAt: "2026-07-25T00:00:00.000Z",
  };
  const state: DatabaseState = {
    schemaVersion: 1,
    organizations: [organization],
    reports: [],
    posts: [{
      id: "route-post-1",
      reportId: "route-report-1",
      organizationId: organization.id,
      publicPackage: {
        title: "Route provenance",
        summary: "Verified route response",
        body: "Public body",
        evidence: [],
      },
      publicPackageCid: "bafkrei-route-artifact",
      publishedAt: "2026-07-29T00:00:00.000Z",
      confirmationKind: "chain",
      payoutState: "open",
      releaseArtifactCid: "bafkrei-route-artifact",
      releaseArtifactReplication: "replicated",
      anchorTransactionHash: "0x222",
      anchorReportSequence: 0,
      publicationStatus: "anchored",
    }],
    votes: [{
      postId: "route-post-1",
      walletId: "private-wallet-id",
      direction: "up",
      intentHash: "private-intent-hash",
      verificationKind: "chain",
      updatedAt: "2026-07-29T00:01:00.000Z",
      voterAddress: "0x999",
      intentId: "public-batch-intent",
      signature: ["0x1", "0x2"],
      chainId: "SN_SEPOLIA",
    }],
    tips: [],
    challenges: [],
    payouts: [],
  };

  try {
    await writeFile(path.join(directory, "canary.json"), `${JSON.stringify(state)}\n`);
    const service = createCanaryService({
      dataDirectory: directory,
      organization,
      serverSecret: "route-test-secret-with-at-least-thirty-two-characters",
      chainId: "SN_SEPOLIA",
      commitmentConfig: {
        chainId: "SN_SEPOLIA",
        helperAddress: "0x333",
        tokenAddress: "0x555",
        amount: "0x1",
      },
      availabilityConfig: { mode: "real", publicationHelperAddress: "0x444" },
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
      publicationAnchorVerifier: {
        async verifyReportPublished() { return { status: "accepted", reportSequence: 0 }; },
      },
      finalizedSignalReader: { async latest() { return null; } },
    });
    const feedHandler = createFeedHandler(() => service);
    const postHandler = createPostHandler(() => service);

    const feedResponse = await feedHandler(new Request("http://canary.test/api/feed"));
    const feed = (await feedResponse.json()) as { posts: Array<Record<string, unknown>> };
    assert.equal(feedResponse.status, 200, JSON.stringify(feed));
    assert.equal(feed.posts.length, 1);
    assert.equal(feed.posts[0].releasedArtifactCid, "bafkrei-route-artifact");
    assert.deepEqual(feed.posts[0].anchor, {
      transactionHash: "0x222",
      replication: "replicated",
      verification: "anchored",
    });

    const postResponse = await postHandler(
      new Request("http://canary.test/api/posts/route-post-1"),
      { params: Promise.resolve({ postId: "route-post-1" }) },
    );
    assert.equal(postResponse.status, 200);
    const direct = await postResponse.json();
    assert.deepEqual(direct.anchor, feed.posts[0].anchor);
    assert.equal(direct.releasedArtifactCid, feed.posts[0].releasedArtifactCid);
    const json = JSON.stringify({ feed, direct });
    for (const forbidden of ["voterAddress", "signature", "chainId", "0x999"]) {
      assert.equal(json.includes(forbidden), false, forbidden);
    }
  } finally {
    await rm(directory, { recursive: true });
  }
});
