import assert from "node:assert/strict";
import { test } from "node:test";
import {
  canonicalBytes,
  canonicalJson,
  sha256Hex,
  sha256HexBytes,
} from "./canonical";

test("canonical JSON and hashes do not depend on object insertion order", () => {
  const left = { z: 3, nested: { b: 2, a: 1 }, omitted: undefined };
  const right = { nested: { a: 1, b: 2 }, z: 3 };
  assert.equal(canonicalJson(left), canonicalJson(right));
  assert.equal(sha256Hex(left), sha256Hex(right));
  assert.equal(canonicalJson(left), '{"nested":{"a":1,"b":2},"z":3}');
});

test("canonical bytes are the exact UTF-8 JSON bytes hashed by sha256Hex", () => {
  const value = { z: 1, a: "line" };

  assert.equal(new TextDecoder().decode(canonicalBytes(value)), canonicalJson(value));
  assert.equal(canonicalBytes(value).at(-1), "}".charCodeAt(0));
  assert.equal(sha256Hex(value), sha256HexBytes(canonicalBytes(value)));
});
