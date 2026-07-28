# Canary demo environment

## Local mode

Copy `.env.example` to `.env.local`, replace `CANARY_SERVER_SECRET`, and run `yarn dev`. `CANARY_DEMO_MODE=true` selects local adapters whose results are always labeled `demo_confirmed` and `confirmationKind: "demo"`; they are suitable for UI/domain rehearsal only and cannot satisfy real on-chain evidence.

Local encrypted envelopes and public release packages live below `CANARY_DATA_DIR`. `GET /api/reports` returns ciphertext envelopes plus the committed author public key/signature so the one trusted demo organization can decrypt and validate the signed package locally. It never returns plaintext, author private material, receipt secrets, or the commitment transaction hash. Because the MVP does not include organization authentication, do not deploy this review surface as a public multi-tenant service.

## Real verification mode

Set `CANARY_DEMO_MODE=false` and configure both:

- `CANARY_CHAIN_VERIFIER_URL`: trusted service that verifies the transaction's immutable organization/report/hash/author-key/storage commitment.
- `CANARY_STRK20_RECONCILER_URL`: organization-operated service that verifies transaction finality and privately reconciles tip or payout details.
- `CANARY_WALLET_VOTE_VERIFIER_URL`: trusted Starknet account-signature verifier for the exact Canary Vote typed data.
- `NEXT_PUBLIC_CANARY_COMMITMENT_HELPER_ADDRESS`: separately owned helper on the same observed network as `CANARY_CHAIN_ID`.
- `NEXT_PUBLIC_CANARY_TIP_POOL_ADDRESS`: private tip recipient/pool on that same observed network.

When a required URL/address is absent or returns anything other than the expected confirmation, Canary fails closed. The app never substitutes an RPC receipt alone for organization-side private transfer reconciliation, and it never treats an account address as a raw Stark public key.

## Evidence still pending

### Sepolia deployer and helper class — 25 July 2026

- OpenZeppelin deployer account: `0x31d722e075a0e4304538bd9d86dbe86d9f8b0a4a891d6be9cd33d7b6285aa0f`
- Account deployment transaction: [`0x59bb…87f2`](https://sepolia.voyager.online/tx/0x059bb37e7da1ab09153cfc31cfe7e1e376d74723cbe98e83c29bd0008ce887f2)
- `CanaryCommitmentHelper` class hash: [`0x20d5…52e8`](https://sepolia.voyager.online/class/0x0020d527f54383bdff187f0b82216601f02c2b76c7eab065ec9992f6578952e8)
- Class declaration transaction: [`0x1d3c…87d7`](https://sepolia.voyager.online/tx/0x01d3cc3795d1a80e0f63d4b2c195ec88ff9eec45f9dc13b353420d40685d87d7)
- Public demo helper instance: [`0x02a5…b00c9`](https://sepolia.voyager.online/contract/0x02a52c72c8b5ef10b1b2e9011cc0d5136c10d378cda87ccb06b9c3d43a9b00c9)
- Instance deployment transaction: [`0x3ff9…d0fc`](https://sepolia.voyager.online/tx/0x03ff9051781269baa45d53d0c4aa082e70bccbc033993c1a49cc8df9e024d0fc)
- ABI-verified STRK20 Sepolia pool (`privacy::interface` class): [`0x254a…0d91`](https://sepolia.voyager.online/contract/0x254a6b2997ef52e9f830ce1f543f6b29768295e8d17e2267d672c552cfe0d91)
- Active pool-bound Canary helper: [`0x00b7…b752`](https://sepolia.voyager.online/contract/0x00b7070314844e8d50bda4f196ad0e9330a989c741105adaa99846bc9812b752)
- Active helper deployment transaction: [`0x0166…bb12`](https://sepolia.voyager.online/tx/0x0166d93cfe14e922606bb2e3b0caec2c4c93cd5a05b5d17ea58ed4ce2251bb12)
- Superseded forwarder-bound helper (25 July 2026): [`0x01d5…2571`](https://sepolia.voyager.online/contract/0x01d5fc9d9f8fe71112f74d5472eb4d5e602d0ab82bdfb7901f4b60b925e72571) — its "pool" `0x075a…316c` is actually the AVNU gas forwarder (`avnu::forwarder::IForwarder`), so `privacy_invoke` reverted with `BAD_POOL` (surfaced as `Paymaster error 156: TRANSACTION_EXECUTION_ERROR`). Pool identity must be verified against the deployed class ABI, not against which contracts appear in wallet transaction traffic.
- Superseded wrong-pool helper: [`0x06c2…a524`](https://sepolia.voyager.online/contract/0x06c299b67569b29f1278ed8a1eba96292feb8a0d09c43f654b4c93681baca524)

The public demo helper instance is configured with the hackathon deployer account as its authorized caller, Sepolia STRK as its token, and the `CANARY_REPORT_COMMITMENT_V1` / `CANARY_HACKATHON_2026` hashes. It proves public hash-recording mechanics only: it is not a STRK20 privacy-pool integration, must remain in demo mode, and must not be represented as private transfers. A real STRK20 deployment remains pending the verified pool configuration. No private key is stored in this repository.

The active pool-bound helper is configured for the ABI-verified pool, Sepolia STRK, `CANARY_REPORT_COMMITMENT_V1`, and the `canary-demo-org` organization hash. Local demo mode now offers an explicit wallet-gated option to submit one commitment through this lane while retaining ciphertext locally. Until a compatible wallet completes a shield/private-action/discovery run, that UI is configuration evidence rather than a claim that STRK20 privacy is working end to end.

### Observed wallet handshake — 25 July 2026

- The installed Xverse browser extension connected through `WalletAccountV6` on Starknet Mainnet and returned Wallet API versions `0.7.2` and `0.10.3`; Canary displayed the masked account, network, and capability without reading a shielded balance.
- The installed Keplr extension also connected through wallet-standard discovery, returned no STRK20-capable Wallet API version, displayed `NO STRK20 API`, and disconnected through `standard:disconnect`.
- No STRK20 action, token spend, balance consent, or transaction was requested during this handshake check.

The following values must remain pending until observed during manual acceptance:

- Ready wallet/extension version: **PENDING**
- Starknet network and chain ID: **PENDING**
- Reward token address, symbol, and decimals: **PENDING**
- Separately owned commitment/helper contract address and audited version: **PENDING**
- Report commitment transaction hash: **PENDING**
- Confirmed/reconciled tip transaction hash: **PENDING**
- Confirmed/reconciled final payout transaction hash: **PENDING**
- Public explorer observations for deposit/withdrawal and private legs: **PENDING**

## Privacy interpretation

Private STRK20 transfers hide the ordinary sender/receiver/token/amount graph from public observers. Deposits, withdrawals, pool-interaction timing, transaction endpoints, wallet/browser/IP metadata, distinctive amounts, Canary/organization knowledge, and authorized disclosure remain possible correlation or disclosure paths. Local tests do not test this property because no wallet proof, pool transaction, or explorer observation occurs.
