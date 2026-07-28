import assert from "node:assert/strict";
import { test } from "node:test";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "./cid";

const EMPTY_SHA256 =
  "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

test("derives the known CIDv1 raw CID for the empty-byte SHA-256 digest", () => {
  assert.equal(
    cidV1FromSha256Hex(EMPTY_SHA256),
    "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
  );
});

test("accepts the lowercase SHA-256 store-key form", () => {
  assert.equal(
    cidV1FromSha256Hex(
      "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
  );
});

test("splits a SHA-256 digest into high and low u128 felts", () => {
  assert.deepEqual(feltPairFromSha256Hex(EMPTY_SHA256), [
    "0xe3b0c44298fc1c149afbf4c8996fb924",
    "0x27ae41e4649b934ca495991b7852b855",
  ]);
});

test("rejects malformed and uppercase SHA-256 digest forms", () => {
  const malformed = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "0xe3b0",
    "sha256-e3b0",
    "0xE3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "SHA256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  ];

  for (const digest of malformed) {
    assert.throws(() => cidV1FromSha256Hex(digest), /lowercase SHA-256 digest/);
    assert.throws(() => feltPairFromSha256Hex(digest), /lowercase SHA-256 digest/);
  }
});
