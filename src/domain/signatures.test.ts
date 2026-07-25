import assert from "node:assert/strict";
import { test } from "node:test";
import { ec, num } from "starknet";
import { verifyStarkSignature } from "./signatures";

test("Stark signature verification accepts the committed key and rejects a modified hash", () => {
  const secret = `0x${Buffer.from(ec.starkCurve.utils.randomPrivateKey()).toString("hex")}`;
  const publicKey = ec.starkCurve.getStarkKey(secret);
  const messageHash = "0x123456";
  const signature = ec.starkCurve.sign(messageHash, secret);
  const dto = { r: num.toHex(signature.r), s: num.toHex(signature.s) };
  assert.equal(verifyStarkSignature(publicKey, messageHash, dto), true);
  assert.equal(verifyStarkSignature(publicKey, "0x123457", dto), false);
});
