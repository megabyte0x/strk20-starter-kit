import assert from "node:assert/strict";
import test from "node:test";
import { constants as snConstants, ec, num } from "starknet";
import { buildCommitmentActions, signVote, supportsWalletApi, walletGate } from "./strk20";

test("Wallet API capability detection requires 0.10+ without reading balances", () => {
  assert.equal(supportsWalletApi([]), false);
  assert.equal(supportsWalletApi(["0.9"]), false);
  assert.equal(supportsWalletApi(["wallet-api:0.10"]), true);
  assert.equal(supportsWalletApi(["1.0.0"]), true);
});

test("wallet gate distinguishes disconnected, unsupported, wrong-network, and ready", () => {
  assert.equal(walletGate({ specs: [], chain: "" }).ready, false);
  const account = {} as never;
  const unsupported = walletGate({ account, specs: ["0.9"], chain: snConstants.StarknetChainId.SN_SEPOLIA });
  assert.equal(unsupported.ready, false);
  if (!unsupported.ready) assert.equal(unsupported.code, "unsupported_wallet");
  const wrongNetwork = walletGate({ account, specs: ["0.10"], chain: "0x123" });
  assert.equal(wrongNetwork.ready, false);
  if (!wrongNetwork.ready) assert.equal(wrongNetwork.code, "wrong_network");
  assert.deepEqual(walletGate({ account, specs: ["0.10"], chain: snConstants.StarknetChainId.SN_SEPOLIA }), {
    ready: true,
    providerIndex: 2,
    network: "SEPOLIA",
  });
});

test("report commitment actions preserve wallet-substituted literal placeholders", () => {
  const actions = buildCommitmentActions({
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    organizationId: "org-1",
    reportId: "report-1",
    encryptedDigest: "0x5",
    reportHash: "0x6",
    authorPublicKey: "0x7",
  });
  assert.equal(actions[1].type, "transfer");
  if (actions[1].type === "transfer") assert.equal(actions[1].amount, "OPEN");
  assert.equal(actions[2].type, "invoke");
  if (actions[2].type === "invoke") {
    assert.deepEqual(actions[2].calldata.slice(-2), ["${poolAddress}", "${openNoteIds[0]}"]);
    assert.equal(actions[2].calldata.length, 8);
    assert.equal(actions[2].calldata[4], "0x6", "canonical Stark hash remains raw");
    assert.notEqual(actions[2].calldata[3], "0x5", "SHA-256 encrypted digest is deterministically felt-encoded");
    for (const felt of actions[2].calldata.slice(0, -2)) {
      assert.ok(num.toBigInt(felt) < ec.starkCurve.CURVE.n, `${felt} must fit the Stark curve field`);
    }
  }
});

test("wallet vote typed data binds post, intent, direction, and active chain", async () => {
  let captured: any;
  const account = {
    signMessage: async (typedData: unknown) => {
      captured = typedData;
      return ["0x1", "0x2"];
    },
  } as never;
  assert.deepEqual(await signVote(account, {
    postId: "post-1",
    direction: "down",
    intentId: "intent-1",
    chain: snConstants.StarknetChainId.SN_MAIN,
  }), ["0x1", "0x2"]);
  assert.equal(captured.domain.chainId, "SN_MAIN");
  assert.deepEqual(captured.message, {
    postId: "post-1",
    direction: "down",
    intentId: "intent-1",
  });
});
