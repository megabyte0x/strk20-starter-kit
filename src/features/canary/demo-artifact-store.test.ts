import assert from "node:assert/strict";
import test from "node:test";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type { ReleasedReportArtifact } from "@/domain/types";
import { canonicalJson, sha256CanonicalJson } from "./crypto";
import {
  demoArtifactStorageKey,
  storeDemoReleasedArtifact,
} from "./demo-artifact-store";

const artifact: ReleasedReportArtifact = {
  version: "canary-released-report-v1",
  postId: "post-demo-1",
  reportId: "report-demo-1",
  organizationId: "organization-demo-1",
  reportHash: "0x123",
  authorPublicKey: "0x456",
  releaseSignature: { r: "0x789", s: "0xabc" },
  publishedAt: "2026-07-29T00:00:00.000Z",
  confirmationKind: "demo",
  publicPackage: {
    title: "A public-interest report",
    summary: "Summary",
    body: "Exact released bytes",
    evidence: [],
  },
};

test("demo publication persists exact canonical artifact bytes under its deterministic CID", async () => {
  const values = new Map<string, string>();
  const storage = {
    setItem(key: string, value: string) {
      values.set(key, value);
    },
    getItem(key: string) {
      return values.get(key) ?? null;
    },
  };
  const artifactSha256 = await sha256CanonicalJson(artifact);
  const expectedCid = cidV1FromSha256Hex(artifactSha256);

  const result = await storeDemoReleasedArtifact(
    { artifact, artifactSha256 },
    storage,
  );

  assert.deepEqual(result, { cid: expectedCid, replication: "local" });
  assert.equal(values.get(demoArtifactStorageKey(expectedCid)), canonicalJson(artifact));
});

test("demo publication fails closed when browser persistence cannot retain exact bytes", async () => {
  const artifactSha256 = await sha256CanonicalJson(artifact);
  const rejectingStorage = {
    setItem() {},
    getItem() {
      return null;
    },
  };

  await assert.rejects(
    storeDemoReleasedArtifact({ artifact, artifactSha256 }, rejectingStorage),
    /persist the released artifact/i,
  );
});
