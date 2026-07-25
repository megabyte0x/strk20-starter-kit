import assert from "node:assert/strict";
import { test } from "node:test";
import { canonicalJson, sha256Hex } from "./canonical";

test("canonical JSON and hashes do not depend on object insertion order", () => {
  const left = { z: 3, nested: { b: 2, a: 1 }, omitted: undefined };
  const right = { nested: { a: 1, b: 2 }, z: 3 };
  assert.equal(canonicalJson(left), canonicalJson(right));
  assert.equal(sha256Hex(left), sha256Hex(right));
  assert.equal(canonicalJson(left), '{"nested":{"a":1,"b":2},"z":3}');
});
