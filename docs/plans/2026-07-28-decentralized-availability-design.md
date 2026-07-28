# Decentralized availability for Canary's public data

Date: 2026-07-28
Status: Approved

## Problem

Released reports, votes, and tip aggregates persist only in `.canary/data` on one
server. If that server disappears or is coerced, the public record disappears with
it. For a whistleblower app, availability of deliberately released material must
not depend on a single entity.

## Goal

Anyone with a Starknet RPC endpoint and any IPFS gateway can rebuild Canary's
entire public feed — released reports, vote counts, rankings — and verify every
byte, without trusting Canary's server. The server keeps its current role for
writes (signature verification, org attestation); what decentralizes is the
availability and verifiability of everything already public.

Out of scope: decentralizing write paths (on-chain vote submission, permissionless
tip reconciliation). Encrypted, un-released reports never replicate anywhere.

## Research basis

Surveyed every repo in the awesome-strk20 list (2026-07-28):

- No repo provides on-chain data availability; all follow the pattern of
  off-chain payloads anchored by on-chain commitments.
- STRK20 pool notes cannot carry data: every encrypted field is a fixed
  single-felt ciphertext; a note's felt is fully consumed by salt + amount.
  Attaching a CID to a note would require forking the pool, prover, and
  discovery library. Rejected.
- The escrow-helper PoC shows the sanctioned helper shape (single
  `privacy_invoke` entrypoint, enum verbs, versioned domain tags, pool-only
  caller check) but emits no events. The strk20-starter-kit Cairo helper is the
  better skeleton — same shape plus an event block.
- The SDK's `ContractDiscoveryProvider` (pure-RPC state reconstruction)
  demonstrates the trust-minimized read posture Canary's rebuild script copies.
- The Anonymous Whistleblower RFP prescribes: encrypted/released content on
  IPFS/Arweave, referenced on-chain; "No server. Contract state is encrypted."
  No code exists for this anywhere — Canary builds it first.

## Design

### 1. On-chain anchor: publication helper (Cairo)

A new versioned helper alongside the deployed commitment helper, started from the
starter-kit skeleton, with two verbs:

- `publish_report` — called through the pool via `privacy_invoke` during the
  author's release flow (pool is `msg.sender`, so publishing stays anonymous).
  Emits `ReportPublished { report_id_hash, package_sha256_hi, package_sha256_lo,
  author_public_key_hash }`. Domain tag `CANARY_PUBLISH:V1`; SHA-256 digests
  split as `u256 { high, low }` (a digest exceeds felt252), matching the SDK's
  packing convention.
- `anchor_batch` — plain external function emitting `BatchAnchored { kind,
  sequence, batch_sha256_hi, batch_sha256_lo, previous_batch_hash }`. Called by
  the Canary operator on a schedule. Permissionless-safe in principle (bogus
  digests fail signature checks on read) but operator-restricted initially to
  avoid event spam.

### 2. Content layer: IPFS beside the existing store

The `ContentStore` port gains an IPFS-backed implementation mirroring every
released package and every batch file. The store already addresses by raw
SHA-256, so the IPFS CIDv1 (raw codec, sha2-256) is derivable from the anchored
digest — events never carry CID strings, and any mirror verifies fetched bytes
against the chain. Canary pins via a pinning service plus its own node; anyone
can re-pin. Public DTOs gain the CID so report pages can offer "verify
independently."

Hard privacy invariant, enforced in code and tests: encrypted envelopes never
reach the IPFS store. Only deliberately released packages and batch files do.

### 3. Votes and tips

Batch files are canonical JSON, hash-chained (each includes the previous batch's
digest, so gaps or rewrites are detectable), containing:

- Tips: org-signed aggregates only — per-post tip-point buckets, already capped
  and log-bucketed. Payer identities and exact amounts stay hidden; attested,
  not proven — the unavoidable cost of private payments.
- Votes: full signed records — post ID, direction, voter wallet address, and the
  post-specific `signMessage` signature already collected. Recounts become
  provable rather than attested. Decision (approved): voter wallet addresses
  become public (the Snapshot model), with a clear "votes are public" notice in
  the voting UI.

### 4. Open rebuild path

A documented spec plus a runnable `scripts/rebuild-feed.ts`: input = RPC URL +
IPFS gateway; scans helper events, derives CIDs, fetches content, verifies
author/vote/org signatures, recomputes `supportScore`/`hotScore` (already
deterministic), and emits the feed. This proves the website is one reader among
many.

### 5. Failure handling

Replication is additive and never blocks core flows — failed pins/anchors queue
and retry; the UI shows per-report replication status.

### 6. Testing

- CID derivation matches store digests.
- Batch hash-chain continuity (gap and rewrite detection).
- Rebuild script reproduces the server feed byte-for-byte from fixtures.
- Redaction tests assert envelopes and un-bucketed tip data can never enter the
  IPFS-bound path.
