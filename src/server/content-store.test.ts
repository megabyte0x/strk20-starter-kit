import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { canonicalBytes, sha256HexBytes } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type { ReleasedReportArtifact } from "@/domain/types";
import { LocalContentAddressedStore } from "./content-store";

const temporaryDirectories: string[] = [];
const ARTIFACT: ReleasedReportArtifact = {
  version: "canary-released-report-v1",
  postId: "post-1",
  reportId: "report-1",
  organizationId: "org-1",
  reportHash: "0x123",
  authorPublicKey: "0x456",
  releaseSignature: { r: "0x1", s: "0x2" },
  publishedAt: "2026-07-28T13:00:00.000Z",
  confirmationKind: "chain",
  publicPackage: {
    title: "Public title",
    summary: "Public summary",
    body: "Public body",
    evidence: [],
  },
};

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true })),
  );
});

test("public artifacts are stored as their exact canonical bytes without a trailing newline", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-content-store-test-"));
  temporaryDirectories.push(directory);
  const rootDirectory = path.join(directory, "cas");
  const store = new LocalContentAddressedStore(rootDirectory);
  const value = ARTIFACT;
  const expectedBytes = canonicalBytes(value);
  const expectedDigest = sha256HexBytes(expectedBytes);

  const { cid, replication } = await store.putPublicArtifact(value);
  const storedBytes = new Uint8Array(
    await readFile(path.join(rootDirectory, "public", `sha256-${expectedDigest.slice(2)}.json`)),
  );

  assert.equal(cid, cidV1FromSha256Hex(expectedDigest));
  assert.equal(replication, "local");
  assert.deepEqual(storedBytes, expectedBytes);
  assert.equal(storedBytes.at(-1), "}".charCodeAt(0));
  assert.notEqual(storedBytes.at(-1), "\n".charCodeAt(0));
  assert.equal(sha256HexBytes(storedBytes), expectedDigest);
  assert.deepEqual(await store.putPublicArtifact(value), { cid, replication: "local" });
});

test("public artifact writes reject a corrupt file at the canonical digest path", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-content-store-test-"));
  temporaryDirectories.push(directory);
  const rootDirectory = path.join(directory, "cas");
  const publicDirectory = path.join(rootDirectory, "public");
  const store = new LocalContentAddressedStore(rootDirectory);
  const value = ARTIFACT;
  const expectedBytes = canonicalBytes(value);
  const cid = `sha256-${sha256HexBytes(expectedBytes).slice(2)}`;
  const storedPath = path.join(publicDirectory, `${cid}.json`);
  const truncatedBytes = expectedBytes.slice(0, -1);
  await mkdir(publicDirectory, { recursive: true });
  await writeFile(storedPath, truncatedBytes);

  await assert.rejects(
    store.putPublicArtifact(value),
    /Content-addressed file integrity mismatch/,
  );
  assert.deepEqual(new Uint8Array(await readFile(storedPath)), truncatedBytes);
});

test("public artifacts return raw CIDv1 while keeping the local digest filename internal", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-content-store-test-"));
  temporaryDirectories.push(directory);
  const rootDirectory = path.join(directory, "cas");
  const store = new LocalContentAddressedStore(rootDirectory);
  const artifact = ARTIFACT;
  const bytes = canonicalBytes(artifact);
  const digest = sha256HexBytes(bytes);

  assert.deepEqual(await store.putPublicArtifact(artifact), {
    cid: cidV1FromSha256Hex(digest),
    replication: "local",
  });
  assert.deepEqual(
    new Uint8Array(
      await readFile(
        path.join(rootDirectory, "public", `sha256-${digest.slice(2)}.json`),
      ),
    ),
    bytes,
  );
});
