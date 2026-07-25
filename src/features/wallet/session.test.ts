import assert from "node:assert/strict";
import test from "node:test";
import { constants as snConstants } from "starknet";
import { providerIndexForChain, walletChangeSnapshot } from "./session";

test("provider selection accepts only the two STRK20 networks", () => {
  assert.equal(providerIndexForChain(snConstants.StarknetChainId.SN_MAIN), 0);
  assert.equal(providerIndexForChain(snConstants.StarknetChainId.SN_SEPOLIA), 2);
  assert.equal(providerIndexForChain("0x123"), undefined);
});

test("wallet changes normalize the authorized account and active CAIP chain", () => {
  assert.equal(walletChangeSnapshot({ features: {} }), undefined);
  assert.equal(walletChangeSnapshot({ accounts: [] }), null);
  assert.deepEqual(walletChangeSnapshot({
    accounts: [{
      address: "0x123",
      publicKey: new Uint8Array(),
      chains: [`starknet:${snConstants.StarknetChainId.SN_SEPOLIA}`],
      features: [],
      label: "Ready account",
      icon: undefined,
    }],
  }), {
    address: "0x123",
    chain: snConstants.StarknetChainId.SN_SEPOLIA,
  });
});
