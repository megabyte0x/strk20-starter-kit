import assert from "node:assert/strict";
import test from "node:test";
import { addrSTRK } from "@/utils/constants";
import { confirmsIrreversibleRelease, publicReportPayload, resolveRewardTokenAddress } from "./api";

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
