import assert from "node:assert/strict";
import test from "node:test";
import { CANARY_PUBLIC_DEMO_HELPER } from "./canaryCommitment";

test("public hackathon helper points only to the verified Sepolia demo deployment", () => {
  assert.deepEqual(CANARY_PUBLIC_DEMO_HELPER, {
    chainId: "SN_SEPOLIA",
    contractAddress: "0x02a52c72c8b5ef10b1b2e9011cc0d5136c10d378cda87ccb06b9c3d43a9b00c9",
    tokenAddress: "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
    explorerUrl: "https://sepolia.voyager.online/contract/0x02a52c72c8b5ef10b1b2e9011cc0d5136c10d378cda87ccb06b9c3d43a9b00c9",
  });
});
