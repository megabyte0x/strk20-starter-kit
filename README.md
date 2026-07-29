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

## Decentralized availability

Canary publishes two complete, content-addressed artifacts: an immutable, author-signed `ReleasedReportArtifact` and an operator-attested `SignedSignalBatchArtifact` containing a full snapshot of public signals. Their CID and SHA-256 identify the exact canonical UTF-8 JSON bytes, with no newline, whitespace wrapper, or other envelope; the publication wallet domain is exactly `CANARY_PUBLISH:V1`. A report is independently checked against its author signature and `ReportPublished` event. Persisted service-mode wallet votes include independently verifiable signatures; tip buckets, tip boost, and `tipsOpen` are Canary-operator-attested aggregates, not organization-signed claims.

In real mode, only posts with accepted `ReportPublished` anchors appear. Every accepted report has an immutable zero-based `report_sequence`. Live repository votes or tips do not change real-feed totals: the latest accepted `BatchAnchored` full snapshot replaces all prior public signal state and signs an exclusive `reportCount` frontier. Reports with `report_sequence >= reportCount` receive deterministic empty votes, zero boost, and open tips, even when delayed POST persistence makes block chronology ambiguous. The anchor identifies the complete released-report artifact, not only its nested public package.

### Configuration and trust root

Start with `.env.example`. Real mode requires `CANARY_SERVER_RPC_URL` plus matching, nonzero `CANARY_PUBLICATION_HELPER_ADDRESS` and `NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS`. `CANARY_IPFS_API_URL` optionally enables best-effort replication to a Kubo API; `NEXT_PUBLIC_CANARY_IPFS_GATEWAY` is UI-only and enables browser links to replicated artifacts. The operator command additionally requires four operator-command variables: `CANARY_DATA_DIR`, `CANARY_OPERATOR_ACCOUNT_ADDRESS`, `CANARY_OPERATOR_ACCOUNT_PRIVATE_KEY`, and `CANARY_OPERATOR_ATTESTATION_PRIVATE_KEY`.

Request handlers never load either operator private key. Verifiers and strangers read the attestation public key from `get_operator_attestation_public_key()` on the explicitly configured helper, never from an organization DTO or trusted environment variable.

There is no recorded deployment of this publication helper. `cairo/address.md` is an older unlabeled/mainnet echo-helper record and supplies neither publication-helper network evidence nor constructor evidence. Operators must provide a verified helper address; do not reuse or promote the address in that file.

The report-frontier protocol intentionally rejects legacy helper, event, and artifact shapes. Before switching to it, use a new verified helper with a fresh `CANARY_DATA_DIR`, or perform a separately verified migration. Do not reuse real anchored rows without `anchorReportSequence`, staged artifacts without `reportCount`, or finalized batches from the legacy shape. Canary performs no automatic reset or backfill, and there is no verified old publication-helper deployment to migrate implicitly.

### Operator batch runbook

1. Set the real-mode RPC/helper variables and all four operator-command variables listed above; configure `CANARY_IPFS_API_URL` only when a reachable Kubo API should receive public artifacts.
2. Run `yarn anchor-batch`. The command builds and signs the next full snapshot from the local repository, stores the exact canonical artifact and durable stage locally, and attempts Kubo replication when configured.
3. The operator reads `get_published_report_count()`, selects the largest contiguous repository-visible prefix, signs it as the batch's exclusive `reportCount`, and submits exactly `anchor_batch(sequence, report_count, batch_sha256_high, batch_sha256_low)`. Finalization requires an accepted matching `BatchAnchored` receipt with the same frontier and digest before the local finalized snapshot advances and the exact stage is cleared.
4. Retry the same command after a crash or uncertain submission. It reuses the exact staged artifact, reconciles an already-accepted sequence and digest from chain, or submits once when the helper still expects that sequence; ambiguity or mismatched evidence fails closed.

Report publication has the same immutable-anchor boundary. Once an exact artifact anchor is accepted, an exact retry may repair local/IPFS replication without a second wallet action or anchor verification. Pending and reverted paths retain the exact artifact; retryable reverts may resubmit that artifact, while ambiguous or terminal evidence fails closed. None is treated as canonical without an accepted matching anchor.

Anyone can rebuild the feed from RPC and IPFS only, without the Canary API, repository, organization registry, or trusted server state:

```bash
yarn rebuild-feed --rpc-url <RPC_URL> --helper-address <ADDRESS> [--ipfs-gateway <URL>] [--out <FILE>]
```

The command requires an explicit helper address and fails the whole rebuild on invalid events, bytes, signatures, snapshot links, or feed invariants. See the [independent rebuild specification](docs/rebuild-spec.md) for the exact verification rules.

Service-mode voter address, intent, signature, and chain ID are deliberately published only inside signed batch artifacts so strangers can verify them; ordinary post/feed DTOs omit those proof fields. Demo votes remain local and non-verifiable. Exact tip amounts, payers, transactions, and payout details remain private; only operator-attested buckets, boost, and tip-open state enter public snapshots.

## Privacy boundary

Inside STRK20, private transfers hide the ordinary sender/receiver/token/amount graph from public observers. Deposits and withdrawals, interaction timing, endpoints, wallet/browser/IP metadata, distinctive amounts, information known to Canary or the organization, and authorized disclosure can still correlate or reveal information. Deposit screening is protocol-enforced; self-hosted proving is not a bypass.

The user's wallet owns registration, notes, keys, and proving. Canary asks the wallet to act and consumes transaction hashes; it never reads a viewing key or creates a proof. See the [builder privacy overview](https://strk20-by-example.org/builder-privacy-overview), [starknet.js wiring guide](https://strk20-by-example.org/starknet-wallet-api/starknet-js), and [WalletAccount guide](https://starknet-js.com/docs/next/guides/account/walletAccount/#with-get-starknet-v6).

## Verification status

Automated tests cover canonical hashing, vote invariants, ranking thresholds and caps, DTO redaction, release immutability, challenge binding/expiry/cancellation/replay, payout concurrency, repository isolation, route validation, and adapter fail-closed behavior. Headless tests and local adapters do not prove a real STRK20 private transfer or public-explorer privacy; the pending wallet/network/token/helper/transaction evidence is tracked in [docs/demo-environment.md](docs/demo-environment.md) and [docs/manual-acceptance.md](docs/manual-acceptance.md).
