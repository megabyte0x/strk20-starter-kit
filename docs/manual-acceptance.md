# Manual acceptance checklist

Record the observed wallet version, network, token, helper address, and transaction hashes in `docs/demo-environment.md`; do not replace pending values from memory or assumptions.

- [ ] Start from a clean local data directory and confirm exactly one active organization appears.
- [ ] Connect the observed Ready extension and confirm privacy capability is available; connect a non-privacy wallet and confirm graceful degradation.
- [ ] Submit an encrypted report and verify no report plaintext, author secret, receipt password, private decryption key, viewing key, note, or proof appears in service state/logs.
- [ ] In trusted organization review, fetch/decrypt the ciphertext locally, compare its signed package to the returned committed author public key/signature, and verify the service response contains no plaintext/private key/receipt secret.
- [ ] Verify the commitment transaction binds organization, report ID, encrypted-envelope digest/storage CID, canonical plaintext report hash, and author public key before the report becomes confirmed.
- [ ] Sign and release a public package; confirm it enters the feed immediately, cannot be replaced, and needs no organization approval.
- [ ] Create/retry/change/clear one connected wallet's `signMessage` vote and confirm account-signature verification plus aggregate changes happen exactly once without storing/exposing the clear wallet address.
- [ ] Send a below-minimum private tip; confirm it remains claimable and contributes zero ranking points.
- [ ] Send confirmed tips from one wallet around each ranking threshold; confirm aggregation occurs before the per-wallet cap and the feed reveals no exact amounts/totals/tippers.
- [ ] Create a claim challenge and reject a modified report hash, different author key, expired challenge, cancelled challenge, and replay.
- [ ] Complete a valid author-key claim; only then enter the reward address and verify it is never persisted or returned in the feed.
- [ ] Reconcile one confirmed payout, confirm tips close while votes remain open, and reject a concurrent or duplicate final payout.
- [ ] Observe the real transactions in a public explorer and document what is public: deposits/withdrawals and interaction timing; do not infer private sender/receiver/token/amount graph privacy from local status labels.

Reference: [STRK20 actions and proofs](https://strk20-by-example.org/actions-and-proofs), [Wallet API overview](https://strk20-by-example.org/starknet-wallet-api/overview), the [WalletAccount guide](https://starknet-js.com/docs/next/guides/account/walletAccount/#with-get-starknet-v6), and the [wallet test dapp](https://starknet-wallet-account.vercel.app/).
