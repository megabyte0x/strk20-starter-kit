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
      {
        type: "(core::felt252, core::felt252, core::starknet::contract_address::ContractAddress)",
      },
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
 * 7. "${poolAddress}" — wallet-substituted literal placeholder
 * 8. "${openNoteIds[0]}" — wallet-substituted literal placeholder
 *
 * The verifier must compare these encodings exactly; it must not hash
 * reportHash a second time or hex-normalize wallet placeholders.
 */
export const CANARY_COMMITMENT_DOMAIN = "CANARY_REPORT_COMMITMENT_V1" as const;

export interface CommitmentCoordinates {
  organizationId: string;
  reportId: string;
  reportHash: string;
  encryptedDigest: string;
  authorPublicKey: string;
  storageCid: string;
}
