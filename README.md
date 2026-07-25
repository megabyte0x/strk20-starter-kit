# Canary

Canary is a Starknet whistleblower-reward MVP: an author submits an encrypted report, may irreversibly release a signed public package, and later proves control of the committed Stark key before an organization sends one private reward payout. The service never receives user private keys, viewing keys, notes, proofs, author secrets, receipt passwords, or a payout destination before authorship verification.

## Setup

Requirements: Node.js 20+ and Yarn 1.22.

```bash
yarn install
cp .env.example .env.local
yarn dev
```

Set `CANARY_SERVER_SECRET` to at least 32 random characters. The checked-in example enables `CANARY_DEMO_MODE=true`; demo commitment and transfer outcomes are returned as `demo_confirmed` with `confirmationKind: "demo"`, never as real chain confirmation. Local state is stored in `.canary/data` using atomic file replacement, and encrypted/public packages use local SHA-256 content-addressed storage.

Useful gates:

```bash
yarn typecheck
yarn test
yarn build
yarn check
```

## Service architecture

- `src/domain` contains canonical hashing, ranking, signatures, DTOs, and domain records.
- `src/server/canary-service.ts` enforces report, vote, tip, challenge, claim, and payout transitions.
- `src/server/file-repository.ts` provides serialized transactions and atomic persistence.
- `src/server/content-store.ts` stores encrypted envelopes and deliberate public-release packages by content hash.
- `src/server/adapters.ts` separates visibly local demo outcomes from trusted real commitment/reconciliation services. Non-demo mode fails closed when either service is missing.
- `src/contracts/canaryCommitment.ts` describes the separately owned helper boundary and exact felt encoding; this app does not deploy or modify Cairo.

Exactly one active organization is seeded from non-secret `CANARY_ORGANIZATION_*` and reward-token metadata. `GET /api/reports` exposes encrypted envelopes for local-demo or trusted-organization review; this MVP has no authentication, so that route must not be exposed as a multi-tenant production review API without an authorization layer.

## API contract

All mutation routes accept same-origin `application/json` and return structured errors under `error.code`.

- `GET /api/organizations`
- `POST /api/reports` — client-generated report ID, encrypted envelope plus its SHA-256 `encryptedDigest`, canonical plaintext `reportHash`, author public key/signature, and commitment transaction hash; the signature is verified before storage
- `GET /api/reports` — organization-review records including ciphertext envelopes and the committed author public key/signature needed for local package validation; never plaintext, private keys, receipt secrets, or commitment transaction hashes
- `POST /api/reports/:reportId/publish` — deliberate public package plus committed-author signature
- `GET /api/feed?sort=hot|new` — public package, vote aggregates, rounded support score, deterministic Hot or newest-first ordering, and tip-open state; invalid sort values return a validation error and never exact tip data
- `GET /api/posts/:postId` — one redacted, deliberately released public post; an unavailable ID returns the standard 404 envelope and never private report or organization-review data
- `POST /api/posts/:postId/votes` — connected wallet address plus its post-specific Starknet `signMessage` intent; real account-signature verification fails closed when unconfigured
- `POST /api/posts/:postId/tips` — transaction hash, connected payer wallet address, and exact amount; the address is immediately HMACed and only the HMAC reaches reconciliation/persistence
- `POST /api/posts/:postId/challenges` — `{}`; returns a random ten-minute bound challenge
- `POST /api/posts/:postId/claims` — proof of the committed key; returns an opaque claim token and private payout preview
- `POST /api/posts/:postId/payouts` — opaque claim token, reward address, and transaction hash; the reward address is transient and never persisted or returned publicly

The public feed implements:

```text
netVotes = upvotes - downvotes
walletTipPoints = min(5, 1 + floor(log2(walletTips / minimumTip)))
tipBoost = min(25, sum(walletTipPoints))
supportScore = netVotes + tipBoost
hotScore = redditHot(supportScore, publishedAt)
```

Tips are aggregated per HMAC wallet ID before conversion. Below-minimum tips remain claimable but add no ranking points; only chain-confirmed, organization-reconciled tips are claimable or rankable. Exact amounts, totals, payer identities, wallet HMACs, transaction hashes, and payout destinations are absent from public DTOs.

## Privacy boundary

Inside STRK20, private transfers hide the ordinary sender/receiver/token/amount graph from public observers. Deposits and withdrawals, interaction timing, endpoints, wallet/browser/IP metadata, distinctive amounts, information known to Canary or the organization, and authorized disclosure can still correlate or reveal information. Deposit screening is protocol-enforced; self-hosted proving is not a bypass.

The user's wallet owns registration, notes, keys, and proving. Canary asks the wallet to act and consumes transaction hashes; it never reads a viewing key or creates a proof. See the [builder privacy overview](https://strk20-by-example.org/builder-privacy-overview), [starknet.js wiring guide](https://strk20-by-example.org/starknet-wallet-api/starknet-js), and [WalletAccount guide](https://starknet-js.com/docs/next/guides/account/walletAccount/#with-get-starknet-v6).

## Verification status

Automated tests cover canonical hashing, vote invariants, ranking thresholds and caps, DTO redaction, release immutability, challenge binding/expiry/cancellation/replay, payout concurrency, repository isolation, route validation, and adapter fail-closed behavior. Headless tests and local adapters do not prove a real STRK20 private transfer or public-explorer privacy; the pending wallet/network/token/helper/transaction evidence is tracked in [docs/demo-environment.md](docs/demo-environment.md) and [docs/manual-acceptance.md](docs/manual-acceptance.md).
