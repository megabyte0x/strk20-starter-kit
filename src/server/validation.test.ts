import assert from "node:assert/strict";
import { test } from "node:test";
import { sha256Hex } from "@/domain/canonical";
import { publicationRequest } from "./validation";

const ARTIFACT = {
  version: "canary-released-report-v1",
  postId: "post-1",
  reportId: "report-1",
  organizationId: "org-1",
  reportHash: "0x123",
  authorPublicKey: "0x456",
  releaseSignature: { r: "0x1", s: "0x2" },
  publishedAt: "2026-07-29T00:00:00.000Z",
  confirmationKind: "chain",
  publicPackage: {
    title: "Released",
    summary: "Summary",
    body: "Body",
    evidence: [{ label: "Evidence", url: "https://example.com" }],
  },
} as const;

function body(overrides: Record<string, unknown> = {}) {
  return {
    artifact: ARTIFACT,
    artifactSha256: sha256Hex(ARTIFACT),
    publicationTransactionHash: "0xabc",
    ...overrides,
  };
}

test("publication request parses the exact released artifact and binds the route report ID", () => {
  assert.deepEqual(publicationRequest(body(), "report-1"), {
    reportId: "report-1",
    artifact: ARTIFACT,
    artifactSha256: sha256Hex(ARTIFACT),
    publicationTransactionHash: "0xabc",
  });
});

test("publication request rejects route mismatch, malformed nested fields, digest, and extra body fields", () => {
  const malformed = [
    [body(), "report-2"],
    [body({ artifactSha256: "0x123" }), "report-1"],
    [body({ artifact: { ...ARTIFACT, organizationId: "bad organization" } }), "report-1"],
    [body({ artifact: { ...ARTIFACT, reportHash: "0xABC" } }), "report-1"],
    [body({ artifact: { ...ARTIFACT, authorPublicKey: "not-hex" } }), "report-1"],
    [body({ artifact: { ...ARTIFACT, publishedAt: "2026-07-29" } }), "report-1"],
    [body({ artifact: { ...ARTIFACT, confirmationKind: "unknown" } }), "report-1"],
    [body({ artifact: { ...ARTIFACT, extra: true } }), "report-1"],
    [{ ...body(), extra: true }, "report-1"],
  ] as const;
  for (const [candidate, routeId] of malformed) {
    assert.throws(() => publicationRequest(candidate, routeId), (error: unknown) =>
      Boolean(error && typeof error === "object" && "code" in error && error.code === "MALFORMED_INPUT"));
  }
});

test("publication transaction hashes from wallets normalize to minimal lowercase hex", () => {
  for (const wireHash of ["0xabc", "0x0abc", "0x00ABC", "0X0abc"]) {
    assert.equal(
      publicationRequest(body({ publicationTransactionHash: wireHash }), "report-1")
        .publicationTransactionHash,
      "0xabc",
    );
  }
  for (const rejected of ["0x0", "0x00", "abc", "0xg1", ""]) {
    assert.throws(
      () => publicationRequest(body({ publicationTransactionHash: rejected }), "report-1"),
      (error: unknown) => Boolean(
        error && typeof error === "object" && "code" in error && error.code === "MALFORMED_INPUT",
      ),
    );
  }
});

test("demo publication omits a transaction hash while real publication requires one", () => {
  const demoArtifact = { ...ARTIFACT, confirmationKind: "demo" as const };
  assert.equal(
    publicationRequest({ artifact: demoArtifact, artifactSha256: sha256Hex(demoArtifact) }, "report-1")
      .publicationTransactionHash,
    undefined,
  );
  assert.throws(
    () => publicationRequest({ artifact: ARTIFACT, artifactSha256: sha256Hex(ARTIFACT) }, "report-1"),
    (error: unknown) => Boolean(
      error && typeof error === "object" && "code" in error && error.code === "MALFORMED_INPUT",
    ),
  );
});
