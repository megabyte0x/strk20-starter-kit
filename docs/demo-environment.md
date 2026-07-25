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
