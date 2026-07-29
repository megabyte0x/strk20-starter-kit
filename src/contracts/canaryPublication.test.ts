import assert from "node:assert/strict";
import test from "node:test";
import { hash, num } from "starknet";
import {
  anchorBatchCalldata,
  buildPublishAnchorInvoke,
  CANARY_PUBLISH_DOMAIN,
} from "./canaryPublication";

const RELEASED_ARTIFACT_SHA256 =
  "0x0000000000000000000000000000000100000000000000000000000000000002";
const EMPTY_SIGNED_BATCH_SHA256 =
  "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

test("publication invoke binds the exact colon-delimited domain", () => {
  const calldata = buildPublishAnchorInvoke({
    reportId: "report-1",
    releasedArtifactSha256: RELEASED_ARTIFACT_SHA256,
    authorPublicKey: "0x07",
    token: "0x01",
    amount: "0x02",
  });

  assert.equal(CANARY_PUBLISH_DOMAIN, "CANARY_PUBLISH:V1");
  assert.equal(
    calldata[0],
    "0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d",
  );
  assert.notEqual(
    calldata[0],
    num.toHex(hash.starknetKeccak("CANARY_PUBLISH_V1")),
  );
});

test("publication invoke emits the released artifact fixture as minimal wallet felts", () => {
  assert.deepEqual(
    buildPublishAnchorInvoke({
      reportId: "report-1",
      releasedArtifactSha256: RELEASED_ARTIFACT_SHA256,
      authorPublicKey: "0x07",
      token: "0x000abc",
      amount: "0x0002",
    }),
    [
      "0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d",
      "0x166ad18f48e77044b8f87c0753c69b75f06f85fc6308f1ad98218ee0b25a3a4",
      "0x1",
      "0x2",
      "0x15663702627f3d8fc4237c51a46b303536bb17f3f65e07c08ad05fecbf4d88e",
      "0xabc",
      "0x2",
      "${poolAddress}",
      "${openNoteIds[0]}",
    ],
  );
});

test("batch anchor calldata binds sequence, exclusive report frontier, and artifact digest", () => {
  const calldata = anchorBatchCalldata("0x0005", "0x0007", EMPTY_SIGNED_BATCH_SHA256);

  assert.deepEqual(calldata, [
    "0x5",
    "0x7",
    "0xe3b0c44298fc1c149afbf4c8996fb924",
    "0x27ae41e4649b934ca495991b7852b855",
  ]);
  assert.equal(calldata.length, 4);
});
