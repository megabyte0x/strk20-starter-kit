import type { StandardEventsChangeProperties } from "@starknet-io/get-starknet-wallet-standard/features";
import { getStarknetChainId } from "@starknet-io/get-starknet-wallet-standard/chains";
import { constants as snConstants } from "starknet";

export type SupportedProviderIndex = 0 | 2;

export type WalletChangeSnapshot = {
  address: string;
  chain: string;
};

export function providerIndexForChain(chain: string): SupportedProviderIndex | undefined {
  if (chain === snConstants.StarknetChainId.SN_MAIN) return 0;
  if (chain === snConstants.StarknetChainId.SN_SEPOLIA) return 2;
  return undefined;
}

export function walletChangeSnapshot(
  change: StandardEventsChangeProperties,
): WalletChangeSnapshot | null | undefined {
  if (change.accounts === undefined) return undefined;
  const account = change.accounts[0];
  if (!account) return null;
  const activeChain = account.chains[0];
  if (!activeChain) return null;
  return {
    address: account.address,
    chain: getStarknetChainId(activeChain),
  };
}
