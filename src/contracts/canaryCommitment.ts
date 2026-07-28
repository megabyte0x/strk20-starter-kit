/**
 * App-side shape for the separately owned commitment helper. The service does
 * not deploy or modify Cairo and never treats this descriptor as confirmation.
 */
export const CANARY_COMMITMENT_ABI = [
  {
    type: "function",
    name: "get_report_commitment",
    inputs: [{ name: "report_id", type: "core::felt252" }],
    outputs: [
      { name: "exists", type: "core::bool" },
      { name: "organization_id_hash", type: "core::felt252" },
      { name: "encrypted_digest_hash", type: "core::felt252" },
      { name: "report_hash", type: "core::felt252" },
      { name: "author_public_key_hash", type: "core::felt252" },
      { name: "token", type: "core::starknet::contract_address::ContractAddress" },
      { name: "amount", type: "core::integer::u128" },
    ],
    state_mutability: "view",
  },
] as const;

/**
 * Exact `privacy_invoke` calldata encoding used by the app and expected by the
 * separately owned helper/verifier, in order:
 *
 * 1. starknetKeccak(UTF-8("CANARY_REPORT_COMMITMENT_V1"))
 * 2. starknetKeccak(UTF-8(organizationId))
 * 3. starknetKeccak(UTF-8(reportId))
 * 4. starknetKeccak(UTF-8(encryptedDigest)) — the digest is SHA-256 text and
 *    cannot be passed raw because it may exceed felt252
 * 5. reportHash raw — canonical reportHash is already a starknetKeccak felt
 * 6. starknetKeccak(UTF-8(authorPublicKey))
 * 7. token address — the configured ERC-20 used by the preceding withdrawal
 * 8. exact input amount — the amount the helper may return to the open note
 * 9. "${poolAddress}" — wallet-substituted literal placeholder
 * 10. "${openNoteIds[0]}" — wallet-substituted literal placeholder
 *
 * The verifier must compare these encodings exactly; it must not hash
 * reportHash a second time or hex-normalize wallet placeholders.
 */
export const CANARY_COMMITMENT_DOMAIN = "CANARY_REPORT_COMMITMENT_V1" as const;
export const CANARY_COMMITMENT_AMOUNT_BASE_UNITS = "0x1" as const;

// Public hackathon demonstration only. This instance records commitment hashes
// on Sepolia; it is not backed by an STRK20 privacy pool.
export const CANARY_PUBLIC_DEMO_HELPER = {
  chainId: "SN_SEPOLIA",
  contractAddress: "0x02a52c72c8b5ef10b1b2e9011cc0d5136c10d378cda87ccb06b9c3d43a9b00c9",
  tokenAddress: "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
  explorerUrl: "https://sepolia.voyager.online/contract/0x02a52c72c8b5ef10b1b2e9011cc0d5136c10d378cda87ccb06b9c3d43a9b00c9",
} as const;

// The Sepolia STRK20 lane used for Canary's wallet-gated hackathon flow. A
// wallet/prover/discovery run is still required before any local report may be
// described as a private on-chain commitment.
// Pool identity was verified against the deployed class ABI
// (privacy::interface::IClient/IServer/IViews), not against wallet traffic:
// 0x075a180e… turned out to be the AVNU gas forwarder, and a helper bound to
// it reverts privacy_invoke with BAD_POOL.
export const CANARY_SEPOLIA_STRK20_LANE = {
  chainId: "SN_SEPOLIA",
  poolAddress: "0x254a6b2997ef52e9f830ce1f543f6b29768295e8d17e2267d672c552cfe0d91",
  helperAddress: "0x00b7070314844e8d50bda4f196ad0e9330a989c741105adaa99846bc9812b752",
  tokenAddress: "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
  poolExplorerUrl: "https://sepolia.voyager.online/contract/0x254a6b2997ef52e9f830ce1f543f6b29768295e8d17e2267d672c552cfe0d91",
  helperExplorerUrl: "https://sepolia.voyager.online/contract/0x00b7070314844e8d50bda4f196ad0e9330a989c741105adaa99846bc9812b752",
} as const;

export interface CommitmentRuntimeConfig {
  chainId: "SN_SEPOLIA";
  helperAddress: string;
  tokenAddress: string;
  amount: string;
}

export interface CommitmentCoordinates extends CommitmentRuntimeConfig {
  organizationId: string;
  reportId: string;
  reportHash: string;
  encryptedDigest: string;
  authorPublicKey: string;
  storageCid: string;
}
