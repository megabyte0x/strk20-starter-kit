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
writes (signature verification and operator attestation); what decentralizes is
the availability and verifiability of everything already public.

Out of scope: decentralizing write paths (on-chain vote submission, permissionless
tip reconciliation). Encrypted, unreleased reports never replicate anywhere.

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
- The Anonymous Whistleblower RFP prescribes encrypted/released content on
  IPFS/Arweave, referenced on-chain. Canary applies that only to deliberately
  public artifacts; encrypted envelopes remain local.

## Design

### 1. Canonical released-report artifact

A report digest identifies one self-contained canonical JSON value, not a bare
`PublicReportPackage`:

```ts
interface ReleasedReportArtifact {
  version: "canary-released-report-v1";
  postId: string;
  reportId: string;
  organizationId: string;
  reportHash: string;
  authorPublicKey: string;
  releaseSignature: StarkSignature;
  publishedAt: string;
  confirmationKind: ConfirmationKind;
  publicPackage: PublicReportPackage;
}
```

The author still signs the existing
`publishAuthorizationPayload({ reportId, reportHash, publicPackageHash })`.
Embedding that signature and every other non-chain input lets a stranger verify
the release and rebuild its feed entry without calling a Canary endpoint. The
transaction hash is obtained from the matching chain event and is deliberately
absent from the artifact, avoiding a circular digest.

That unchanged signature does not bind `postId` or `publishedAt`. Replay
protection therefore belongs to the publication helper: each `report_id_hash`
may be consumed exactly once, and the one accepted event anchors the complete
artifact containing the chosen values. A hash collision is treated as an
already-published report rather than resolved off-chain.

The client chooses `postId` and `publishedAt`, builds the artifact, and computes
its digest before requesting the wallet anchor. The server reconstructs and
validates the artifact from the publish request, including its IDs, timestamp,
report fields, package hash, signature, and digest, and persists those exact
client-selected values. It never regenerates either value after anchoring.

All public artifact bytes are exactly `canonicalJson(value)` encoded as UTF-8,
with no trailing newline. `sha256Hex(value)`, the local content key, the raw
CIDv1 derivation, and the on-chain high/low digest pair therefore identify the
same bytes.

### 2. On-chain anchor: publication helper (Cairo)

A new versioned helper alongside the commitment helper has two write operations:

- `publish_report`, called through the pool via `privacy_invoke` during the
  author's release flow. It emits
  `ReportPublished { report_sequence, report_id_hash, artifact_sha256_high,
  artifact_sha256_low, author_public_key_hash }`. The raw values are in the
  artifact; rebuild checks that `starknetKeccak(reportId)` and
  `starknetKeccak(authorPublicKey)` equal the event hashes. Domain tag:
  `CANARY_PUBLISH:V1`.
- `anchor_batch(sequence, report_count, batch_sha256_high, batch_sha256_low)`,
  a plain operator-only external function with exactly four arguments. It checks
  the caller, next sequence, and nondecreasing exclusive report frontier bounded
  by `get_published_report_count()`. It emits `BatchAnchored` with `report_count`
  and the previous digest read from contract storage, then advances state. The
  caller never supplies the previous digest.

SHA-256 digests use a `(u128 high, u128 low)` pair because a digest exceeds
felt252. Helper storage holds the constructor-supplied pool address, operator
account address and operator attestation public key, plus a used-report set keyed
by `report_id_hash`, the next zero-based report sequence, and the last anchored
report frontier. `publish_report` rejects a used hash, marks a new hash used,
assigns and advances `published_report_count`, and emits exactly one event atomically. Public views expose publication status,
both report counts, the current batch sequence/digest, and the attestation key, so RPC plus the helper
address is the complete verification interface. Attestation verification never
depends on `/api/organizations` or another Canary endpoint.

### 3. Signed full-snapshot signal batches

A batch CID/digest identifies this canonical JSON artifact:

```ts
interface SignedSignalBatchArtifact {
  version: "canary-signed-signal-batch-v1";
  batch: SignalBatch;
  attestation: StarkSignature;
}

interface SignalBatch {
  sequence: number;
  reportCount: number;
  previousBatchSha256: string | null;
  generatedAt: string;
  votes: PublicVoteRecord[];
  tipAggregates: Array<{
    postId: string;
    tipBoost: number;
    walletTipPoints: number[];
    tipsOpen: boolean;
  }>;
}
```

Each batch is a full snapshot, not a delta: it includes all then-provable vote
records and one attested tip/routing row for every report sequence below its
exclusive `reportCount`. A report at or beyond the latest frontier deterministically starts
with no votes, zero tip points/boost, and `tipsOpen: true` until the next batch.
Each vote carries the verified vote's `chainId` so an independent reader can
reconstruct the exact typed-data message; newly verified votes always persist
that value before becoming batch-eligible.
Payer identities and exact tip amounts remain private. Tip aggregates, including
`tipsOpen`, are Canary-operator-attested; they are not organization-signed and
are not presented as cryptographic payment proofs.

The unsigned digest is `batchSha256 = sha256Hex(batch)`. The operator signs:

```ts
starkMessageHash({
  action: "canary-signal-batch-attestation",
  version: 1,
  batchSha256,
})
```

This is the precise `CANARY_SIGNAL_BATCH_ATTESTATION_V1` domain. The signature
does not make its own message circular, while `sha256Hex(signedArtifact)` binds
the signature and payload together for IPFS and the contract anchor.
`previousBatchSha256` is `sha256Hex(previousSignedArtifact)`, not the unsigned
batch digest. Chain verification therefore operates over signed artifacts.

### 4. Finalized signal seam and canonical feed

The latest accepted anchored signed batch is the only signal state visible in
Canary's canonical public feed. Votes or tips accepted by the write repository
after that batch remain pending until the next batch is anchored. A finalized
batch ledger persists the signed artifact, digest, and accepted transaction/event
metadata only after transaction acceptance; a reader exposes its latest verified
snapshot to `CanaryService.listFeed` and to tests. This seam keeps the server
reader and independent rebuild at one identical signal boundary.

In real mode, a report enters the canonical feed only after the server verifies
that its `anchorTransactionHash` is accepted and contains a matching
`ReportPublished` event emitted by the configured helper for that artifact
sequence, digest, report ID hash, and author-key hash. The exact sequence is
persisted as `anchorReportSequence`. A transaction-hash string alone is
not evidence. Pending or failed anchors may be retained for retry, but are
excluded from canonical feed and post reads.

An exact retry using the same artifact and already-accepted transaction is
idempotent. Any different artifact or transaction for an already published
`report_id_hash` is rejected as `DUPLICATE_REPORT_PUBLICATION`. Rebuild likewise
fails deterministically if its event input contains more than one publication
for a report hash; it never chooses a first or last event.

Demo mode may continue to show explicitly local, non-verifiable reports and live
signals. It never labels them chain-anchored and is outside the rebuild parity
claim.

### 5. Content layer: IPFS beside the existing store

The content module has a narrow public-artifact interface with two adapters: the
local content-addressed store and a replicating store backed by Kubo. It accepts
only `ReleasedReportArtifact` and `SignedSignalBatchArtifact`. Both adapters use
the same canonical bytes and verify that Kubo returns the raw CIDv1 derivable
from the SHA-256 digest. Canary can pin through its configured node; anyone can
re-pin from any gateway.

The encrypted-envelope method stays local and outside the replication seam.
Tests enforce that encrypted envelopes, exact tip amounts, payer HMACs, and tip
transaction hashes cannot reach IPFS-bound bytes.

### 6. Open rebuild path

The runnable `scripts/rebuild-feed.ts` takes only an RPC URL, helper address, and
IPFS gateway. It:

1. scans `ReportPublished` and `BatchAnchored` events from the configured helper;
2. derives raw CIDs, fetches canonical bytes, and checks each full artifact hash;
3. checks raw report ID and author-key values against the report event hashes,
   rejects duplicate `report_id_hash` values, then verifies each existing author
   release signature;
4. reads the operator attestation public key from the helper, verifies the latest
   fully valid signed-batch chain (sequence, stored previous digest, artifact
   continuity, event digest, and attestation), and verifies every vote signature;
5. combines all verified report artifacts with the latest accepted batch snapshot's
   exclusive report frontier
   and applies the existing deterministic ranking functions and sort tie-breakers.

Its acceptance test deep-compares the result with `CanaryService.listFeed` using
the same report anchors and finalized batch boundary. No organization DTO or
Canary server endpoint participates in verification.

### 7. Failure handling

Replication retries are additive because the canonical bytes and digest already
exist locally. Anchoring is not optional for the real canonical feed: a missing,
pending, reverted, or mismatched report anchor keeps the release out of that
feed. Batch artifacts are persisted to the finalized ledger only after an
accepted matching event; failed submissions leave repository signals pending
for a later batch attempt.

### 8. Testing and operational truth

- CID derivation matches SHA-256 over canonical artifact bytes with no newline.
- Released artifacts are self-contained; event hashes bind their report ID and
  author public key; transaction hashes remain event metadata only.
- Publication tests assert the exact `CANARY_PUBLISH:V1` domain and reject both
  the underscore variant and a second use of the same `report_id_hash`.
- Signed batch attestations use the domain-separated unsigned batch digest, and
  chain continuity links full signed artifact digests.
- Vote tests persist and round-trip `chainId` from verified write through signed
  batch and rebuild signature verification.
- Cairo tests cover the exact four-argument `anchor_batch`, caller/sequence/frontier
  checks, stored previous digest emission, state advance, and key views using
  Scarb 2.18.0 via `cd cairo && asdf exec scarb test` in this checkout.
- Real-mode service tests exclude unanchored reports and unfinalized signals;
  rebuild parity tests compare at the same finalized-anchor boundary.
- Redaction tests assert envelopes and unbucketed tip data never enter the
  IPFS-bound path.
- Documentation records a deployed publication-helper address only when one has
  actually been deployed and recorded; otherwise rebuild usage requires an
  explicit `--helper-address`.
