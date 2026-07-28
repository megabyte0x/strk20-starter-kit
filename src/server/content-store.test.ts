import assert from "node:assert/strict";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { canonicalBytes, sha256HexBytes } from "@/domain/canonical";
import { LocalContentAddressedStore } from "./content-store";

const temporaryDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(
    temporaryDirectories.splice(0).map((directory) => rm(directory, { recursive: true })),
  );
});

test("public packages are stored as their exact canonical bytes without a trailing newline", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-content-store-test-"));
  temporaryDirectories.push(directory);
  const rootDirectory = path.join(directory, "cas");
  const store = new LocalContentAddressedStore(rootDirectory);
  const value = {
    z: "last",
    nested: { beta: 2, alpha: "snowman: ☃" },
    a: "first",
  };
  const expectedBytes = canonicalBytes(value);
  const expectedDigest = sha256HexBytes(expectedBytes);

  const { cid } = await store.putPublicPackage(value);
  const storedBytes = new Uint8Array(
    await readFile(path.join(rootDirectory, "public", `${cid}.json`)),
  );

  assert.equal(cid, `sha256-${expectedDigest.slice(2)}`);
  assert.deepEqual(storedBytes, expectedBytes);
  assert.equal(storedBytes.at(-1), "}".charCodeAt(0));
  assert.notEqual(storedBytes.at(-1), "\n".charCodeAt(0));
  assert.equal(sha256HexBytes(storedBytes), expectedDigest);
  assert.deepEqual(await store.putPublicPackage(value), { cid });
});

test("public package writes reject a corrupt file at the canonical digest path", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-content-store-test-"));
  temporaryDirectories.push(directory);
  const rootDirectory = path.join(directory, "cas");
  const publicDirectory = path.join(rootDirectory, "public");
  const store = new LocalContentAddressedStore(rootDirectory);
  const value = { a: "canonical", z: 1 };
  const expectedBytes = canonicalBytes(value);
  const cid = `sha256-${sha256HexBytes(expectedBytes).slice(2)}`;
  const storedPath = path.join(publicDirectory, `${cid}.json`);
  const truncatedBytes = expectedBytes.slice(0, -1);
  await mkdir(publicDirectory, { recursive: true });
  await writeFile(storedPath, truncatedBytes);

  await assert.rejects(
    store.putPublicPackage(value),
    /Content-addressed file integrity mismatch/,
  );
  assert.deepEqual(new Uint8Array(await readFile(storedPath)), truncatedBytes);
});
