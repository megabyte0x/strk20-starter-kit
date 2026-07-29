# Decentralized Availability Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Anyone with a Starknet RPC endpoint and an IPFS gateway can rebuild and verify Canary's entire public feed without trusting Canary's server.

**Architecture:** Self-contained released-report artifacts and signed full-snapshot signal-batch artifacts replicate to IPFS as canonical JSON bytes. A Cairo publication helper anchors their SHA-256 digests, exposes the operator attestation public key, and emits the stored previous batch digest. Real-mode server reads include only event-verified report anchors and the latest finalized batch snapshot. A rebuild script reconstructs the same feed from RPC + IPFS alone. Design doc: `docs/plans/2026-07-28-decentralized-availability-design.md`.

**Tech Stack:** TypeScript (Next.js 16, `tsx --test` node:test), starknet.js 10.4, Cairo/Scarb 2.18.0, Kubo HTTP RPC.

**Conventions in this repo:**

- Tests live next to sources as `*.test.ts`, run with `yarn test` (all) or `yarn tsx --test <file>` (one file). Node's built-in `node:test` + `node:assert/strict` are used.
- All hashes are lowercase `0x…` hex. `sha256Hex(value)` from `src/domain/canonical.ts` hashes `canonicalJson(value)`.
- Artifact bytes are UTF-8 `canonicalJson(value)` with **no trailing newline**. The local SHA-256 key, raw CIDv1, and on-chain digest pair must all identify those exact bytes.
- Never log or persist plaintext confidential reports, private keys, or un-HMAC'd tip payer addresses. Encrypted envelopes must never cross the IPFS replication seam.
- Commit after every green task, using `feat:`/`test:`/`docs:` prefixes.

---

## Phase 1 — Canonical domain primitives (TypeScript, no network I/O)

### Task 1: CID derivation and canonical artifact bytes

**Files:**

- Create: `src/domain/cid.ts`
- Test: `src/domain/cid.test.ts`
- Modify: `src/domain/canonical.ts`
- Test: `src/domain/canonical.test.ts`

Implement `canonicalBytes(value): Uint8Array` as UTF-8 `canonicalJson(value)` with no newline. Implement `cidV1FromSha256Hex` for CIDv1/raw/sha2-256 and `feltPairFromSha256Hex` for a `(u128 high, u128 low)` pair. Accept lowercase `0x<64 hex>` and the existing `sha256-<64 hex>` store form; reject malformed or uppercase digests so one canonical representation crosses every interface.

Tests must cover the known empty-byte CID
`bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku`, store-key input, high/low splitting, malformed input, and this invariant:

```ts
const value = { z: 1, a: "line" };
assert.equal(new TextDecoder().decode(canonicalBytes(value)), canonicalJson(value));
assert.equal(canonicalBytes(value).at(-1), "}".charCodeAt(0));
assert.equal(sha256Hex(value), sha256HexBytes(canonicalBytes(value)));
```

If a byte-hash helper is needed, add a narrowly named `sha256HexBytes(bytes)` rather than hashing a `Uint8Array` through JSON normalization.

Run `yarn tsx --test src/domain/cid.test.ts src/domain/canonical.test.ts`. Commit `feat: derive canonical artifact CIDs and felt pairs`.

### Task 2: Released-report and signed-batch artifact contracts

**Files:**

- Create: `src/domain/availability.ts`
- Test: `src/domain/availability.test.ts`
- Modify: `src/domain/types.ts`

Define these exact public artifact shapes:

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

interface PublicVoteRecord {
  postId: string;
  direction: "up" | "down";
  intentId: string;
  walletAddress: string;
  signature: string[];
  chainId: string;
  updatedAt: string;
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

interface SignedSignalBatchArtifact {
  version: "canary-signed-signal-batch-v1";
  batch: SignalBatch;
  attestation: StarkSignature;
}
```

`buildReleasedReportArtifact` accepts all values explicitly; it must not call a clock or ID generator. `validateReleasedReportArtifact` accepts the existing signature verifier, validates IDs and timestamp shape, recomputes `publicPackageHash`, and verifies `releaseSignature` against the existing
`publishAuthorizationPayload({ reportId, reportHash, publicPackageHash })`. The artifact hash is `sha256Hex(artifact)`; a transaction hash is never a field.

The unchanged release signature intentionally does not cover `postId` or `publishedAt`; contract-enforced one-time use of `report_id_hash` in Task 4 prevents replay with alternate artifact metadata. Add a test showing that changing either value changes the artifact digest while leaving the existing release signature valid, so this security dependency stays explicit.

Define `CANARY_SIGNAL_BATCH_ATTESTATION_V1` as the `{ action, version }` prefix and use it in:

```ts
function signalBatchAttestationMessage(batch: SignalBatch) {
  return starkMessageHash({
    ...CANARY_SIGNAL_BATCH_ATTESTATION_V1,
    batchSha256: sha256Hex(batch),
  });
}
```

`buildSignalBatch` creates a full snapshot through the exclusive zero-based `reportCount` frontier. Its `previousBatchSha256` is `sha256Hex(previousSignedArtifact)`, never the unsigned previous batch hash. `verifySignedBatchChain` checks sequence from zero, nondecreasing frontiers, previous **signed artifact** digests, artifact signatures using an injected operator public key verifier, and full-snapshot uniqueness (one vote state per voter/post and exactly one tip row per included report). An empty chain is valid; a nonzero chain head, gap, rewrite, frontier rewind, bad attestation, duplicate aggregate, or pointer to `sha256Hex(previous.batch)` is invalid.

Add optional persistence fields to `PostRecord` now so later tasks compile in dependency order: `releaseArtifact?`, `releaseArtifactCid?`, `releaseArtifactSha256?`, `anchorTransactionHash?`, and `publicationStatus?: "pending" | "anchored" | "failed" | "demo"`. Absence on legacy real records means unanchored; demo behavior is selected explicitly by the service mode, not inferred as chain proof.

Run `yarn tsx --test src/domain/availability.test.ts`. Commit `feat: define verifiable public availability artifacts`.

### Task 3: Publication anchoring calldata descriptor

**Files:**

- Create: `src/contracts/canaryPublication.ts`
- Test: `src/contracts/canaryPublication.test.ts`
- Reference: `src/contracts/canaryCommitment.ts`

Mirror the existing commitment descriptor's naming and minimal-hex normalization. Export `CANARY_PUBLISH_DOMAIN = "CANARY_PUBLISH:V1"`; this colon form is the only publication domain string. The first `privacy_invoke` value is `starknetKeccak("CANARY_PUBLISH:V1")`, followed by `starknetKeccak(reportId)`, released-artifact digest high/low, `starknetKeccak(authorPublicKey)`, token, amount, `${poolAddress}`, `${openNoteIds[0]}`. The descriptor accepts the digest of the complete `ReleasedReportArtifact`, not a `PublicReportPackage` digest.

Define the operator call with exactly this interface:

```ts
anchorBatchCalldata(sequence, reportCount, signedArtifactSha256) // returns [sequence, reportCount, high, low]
```

There is no previous-digest calldata variant. TypeScript tests must assert `CANARY_PUBLISH_DOMAIN === "CANARY_PUBLISH:V1"`, the first felt equals `0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d`, and the underscore string hashes differently. Tests also assert the fixture felts and that the batch call has exactly four values.

Run `yarn tsx --test src/contracts/canaryPublication.test.ts`. Commit `feat: describe publication artifact anchor calldata`.

---

## Phase 2 — Cairo publication helper

### Task 4: Publication helper contract

**Files:**

- Create: `cairo/src/publication.cairo`
- Modify: `cairo/src/lib.cairo`
- Create: `cairo/tests/publication_test.cairo`

Read the starter-kit event-bearing `privacy_invoke` skeleton and the awesome-strk20 escrow helper before implementing. Copy the starter kit's `OpenNoteDeposit` layout exactly; preserve the pool-only caller check and enum/domain-tag conventions.

Contract storage contains the constructor-supplied pool address, operator account address, and operator attestation public key; it also contains `published_report_ids: Map<felt252, bool>`, `published_report_count: u64`, `next_batch_sequence: u64`, `last_batch_report_count: u64`, and the last signed-artifact digest pair. Expose read-only views for `is_report_published(report_id_hash)`, both report counts, the operator attestation public key, next sequence, and last digest. A stranger must be able to obtain publication state and the signing key from RPC + helper address alone.

Events:

```cairo
#[event]
struct ReportPublished {
    #[key]
    report_sequence: u64,
    #[key]
    report_id_hash: felt252,
    artifact_sha256_high: u128,
    artifact_sha256_low: u128,
    author_public_key_hash: felt252,
}

#[event]
struct BatchAnchored {
    #[key]
    sequence: u64,
    report_count: u64,
    batch_sha256_high: u128,
    batch_sha256_low: u128,
    previous_batch_sha256_high: u128,
    previous_batch_sha256_low: u128,
}
```

`privacy_invoke` requires its domain hash to equal `starknetKeccak("CANARY_PUBLISH:V1")`, whose exact felt is `0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d`; the underscore variant is invalid. After validating all other nonzero fields, it requires `published_report_ids[report_id_hash] == false`, sets it to `true`, assigns the current zero-based `published_report_count` as `report_sequence`, advances that count, emits `ReportPublished`, and returns the open-note span. Cairo transaction atomicity prevents a used mark or count advance without its event. `anchor_batch(sequence, report_count, batch_sha256_high, batch_sha256_low)` has exactly four arguments, permits only the stored operator account, requires `sequence == next_batch_sequence`, requires `last_batch_report_count <= report_count <= published_report_count`, rejects a zero digest, emits the frontier and previous digest from storage, then advances state. The caller never supplies a previous digest.

Tests cover views/constructor values, exact equality of the Cairo domain-hash constant to the felt above, rejection of the underscore-domain hash, valid publish fields, zero-field rejection, `is_report_published` changing only after success, a second `publish_report` for the same `report_id_hash` reverting without a second event, non-operator rejection, out-of-order batch sequence rejection, exact stored previous digest in the second batch event, and state advance. Pin Scarb 2.18.0 and run the checkout-proven command `cd cairo && asdf exec scarb test`. Commit `feat: anchor publication artifacts and signed batches in Cairo`.

Deployment is an operator action outside runtime code. A future deployment record must identify this publication helper, network, address, class hash, and constructor values; do not reuse an unlabeled address from `cairo/address.md`.

---

## Phase 3 — Canonical storage, replication, and finalized signals

### Task 5: Canonical local storage and Kubo replication target

**Files:**

- Modify: `src/server/content-store.ts`
- Create: `src/server/content-store.test.ts`
- Create: `src/server/ipfs-store.ts`
- Create: `src/server/ipfs-store.test.ts`
- Modify: `src/server/ports.ts`

Change local public writes to store exactly `canonicalBytes(value)` with no trailing newline. Keep encrypted-envelope storage local; compatibility of its existing file layout may be preserved separately. Add a `ReplicationTarget` interface:

```ts
putBytes(bytes: Uint8Array): Promise<{ cid: string }>;
```

`KuboReplicationTarget` posts the supplied bytes as one exact raw block to
`/api/v0/block/put?cid-codec=raw&mhtype=sha2-256&mhlen=-1&pin=true&allow-big-block=false`.
Derive the expected raw CIDv1 from `sha256HexBytes(bytes)` and throw if Kubo
returns anything else. Inject `fetch` in the constructor for tests.

Tests read stored public bytes back and assert byte-for-byte equality with `canonicalBytes`, including no newline; Kubo tests cover matching CID, mismatch, and network failure.

Run `yarn tsx --test src/server/content-store.test.ts src/server/ipfs-store.test.ts`. Commit `feat: store and replicate exact canonical artifact bytes`.

### Task 6: Replicating artifact store and status ledger

**Files:**

- Create: `src/server/replicating-store.ts`
- Test: `src/server/replicating-store.test.ts`
- Modify: `src/server/ports.ts`

Deepen the content-store interface around two deliberate inputs: encrypted envelopes and public availability artifacts. Add `putPublicArtifact`, accepting only `ReleasedReportArtifact | SignedSignalBatchArtifact`; its implementation stores locally first, then best-effort replicates the exact local canonical bytes. Keep the existing bare-package method temporarily local-only so intermediate commits remain green; Task 11 replaces its last caller and removes it from the final interface. Replication failures are recorded but do not erase the local artifact.

Maintain an atomic `<dataDir>/replication.json` ledger keyed by artifact SHA-256 with `{ state: "pending" | "replicated" | "failed", attempts, lastError?, updatedAt, cid }`. Use the temp-file + rename pattern from `src/server/file-repository.ts`; `retryPending()` may run opportunistically.

Tests prove that only the two public artifact versions replicate; encrypted envelopes never call the target; a success records the derived CID; failure remains local and records `failed`; retry becomes `replicated`; malformed/unversioned values are rejected before the target.

Run `yarn tsx --test src/server/replicating-store.test.ts`. Commit `feat: replicate only public availability artifacts`.

### Task 7: Container and environment wiring

**Files:**

- Modify: `src/server/container.ts`
- Modify: `.env.example`
- Test: extend `src/server/canary-service.test.ts` factory setup as needed

Wire `ReplicatingContentStore` only when `CANARY_IPFS_API_URL` is set. Add an explicit availability mode/config to `CanaryServiceFactoryOptions`, including the configured publication helper address. Real mode requires a nonzero `CANARY_PUBLICATION_HELPER_ADDRESS` (with `NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS` for browser calldata/explorer links); demo mode may omit it and must label output local/non-verifiable.

Document operator-only script variables for Task 10 without loading them in request handlers: `CANARY_OPERATOR_ACCOUNT_ADDRESS`, `CANARY_OPERATOR_ACCOUNT_PRIVATE_KEY`, and `CANARY_OPERATOR_ATTESTATION_PRIVATE_KEY`. The attestation **public** key is read from the helper in verification flows, not from an organization DTO or trusted server env.

Run `yarn typecheck && yarn test`. Commit `feat: wire decentralized availability configuration`.

### Task 8: Persist provable public vote records

**Files:**

- Modify: `src/domain/types.ts`
- Modify: `src/server/canary-service.ts`
- Test: extend `src/server/canary-service.test.ts`

Add optional `voterAddress`, `intentId`, `signature`, and `chainId` fields to `VoteRecord`; keep the HMAC `walletId` as the internal dedupe key. After existing wallet signature verification succeeds, every new or updated vote stores all four public fields, with `chainId` taken from the server's verified `CanaryService` chain configuration rather than trusted from request JSON. Optional persistence fields keep schema-version-1 state readable; a row missing any of the four is legacy and cannot enter a provable snapshot.

Tests assert the configured chain ID is stored on insert and update and survives a repository round-trip. Also assert voter addresses and chain IDs do not leak through ordinary per-post DTOs. Their deliberate disclosure surface is the signed signal-batch artifact, and Task 14 adds an explicit UI notice.

Run `yarn tsx --test src/server/canary-service.test.ts`. Commit `feat: persist signatures for public vote snapshots`.

### Task 9: Full-snapshot assembly and finalized batch ledger

**Files:**

- Create: `src/server/signal-batches.ts`
- Create: `src/server/signal-batches.test.ts`
- Create: `src/server/finalized-batches.ts`
- Create: `src/server/finalized-batches.test.ts`
- Modify: `src/server/ports.ts`

`assembleSignalBatch(state, previousSignedArtifact, generatedAt, reportCount)` includes only anchored posts with a persisted unique `anchorReportSequence < reportCount`, every provable current `up`/`down` vote for those posts, and exactly one per-post aggregate derived with the existing ranking functions: `tipBoost`, `walletTipPoints`, and `tipsOpen`. A vote is provable only when voter address, intent ID, signature, and chain ID are all present; map the persisted `chainId` into `PublicVoteRecord` without a default. It is a full snapshot, never a delta; `none` and legacy vote rows are omitted. The frontier cannot decrease, and every sequence below it must be locally visible. Sort votes by post ID then normalized wallet address, tip rows by post ID, and each anonymous point list numerically so the same state produces the same bytes. Canonical JSON tests must prove exact amounts, payer HMACs, tip transaction hashes, and encrypted envelopes are absent.

Create a `FinalizedSignalReader` seam and file adapter under `<dataDir>/batches/`. A finalized ledger entry stores the `SignedSignalBatchArtifact`, its SHA-256/CID, accepted transaction hash, and matching `BatchAnchored` event metadata. The writer rejects sequence gaps and digest/event mismatches and writes atomically. Its read interface returns the latest verified artifact or `null`; it must not expose staged/unaccepted artifacts.

Tests cover full-snapshot replacement semantics, new anchored posts with empty signals, `tipsOpen`, verified vote `chainId` persistence-to-batch round-trip, omission of a vote missing `chainId`, previous **signed artifact** linkage, forbidden-data redaction, atomic round-trip, and rejection of a receipt whose event digest does not match the artifact.

Run `yarn tsx --test src/server/signal-batches.test.ts src/server/finalized-batches.test.ts`. Commit `feat: assemble and read finalized signal snapshots`.

---

## Phase 4 — Accepted on-chain anchoring flows

### Task 10: Operator signed-batch anchoring script

**Files:**

- Create: `scripts/anchor-signal-batch.ts`
- Modify: `src/server/signal-batches.ts`
- Modify: `package.json`
- Test: extend `src/server/signal-batches.test.ts` and `src/server/finalized-batches.test.ts`

Add `"anchor-batch": "tsx scripts/anchor-signal-batch.ts"`. The script:

1. loads repository state and the latest finalized signed artifact;
2. assembles a full snapshot using Task 9 and sets its pointer to `sha256Hex(previousSignedArtifact)`;
3. computes `batchSha256 = sha256Hex(batch)`, signs the Task 2 domain-separated message with `CANARY_OPERATOR_ATTESTATION_PRIVATE_KEY`, and builds `SignedSignalBatchArtifact`;
4. checks that the derived signing public key equals the helper's public attestation-key view;
5. reads the helper's published report count, chooses the largest contiguous repository-visible prefix without decreasing the prior finalized frontier, stores/replicates the signed artifact, derives its full-artifact digest, and submits exactly `anchor_batch(sequence, reportCount, high, low)` from `CANARY_OPERATOR_ACCOUNT_ADDRESS`;
6. waits for transaction acceptance and verifies the receipt contains a matching `BatchAnchored` event emitted by the configured helper, including the contract-stored previous signed-artifact digest;
7. only then writes the finalized ledger entry and prints the transaction hash.

Never persist a staged artifact as finalized before acceptance. If the contract sequence already equals this artifact's next sequence, continue normally. If it is one ahead, exit successfully only when the on-chain event digest equals the locally staged artifact; otherwise fail loudly and require reconciliation. Any larger sequence divergence is an error, not an idempotent success.

Extract receipt/event matching into a tested function. Run focused tests and `yarn typecheck`. Commit `feat: attest and anchor full signal snapshots`.

### Task 11: Event-verified report release and canonical server reader

**Files:**

- Modify: `src/features/wallet/strk20.ts`
- Test: `src/features/wallet/strk20.test.ts`
- Modify: `src/features/canary/CanaryApp.tsx`
- Modify: `src/features/canary/flow.ts`
- Test: `src/features/canary/flow.test.ts`
- Modify: `src/features/canary/api.ts`
- Test: `src/features/canary/api.test.ts`
- Modify: `src/app/api/reports/[reportId]/publish/route.ts`
- Modify: `src/server/validation.ts`
- Modify: `src/server/ports.ts`
- Modify: `src/server/content-store.ts`
- Modify: `src/server/replicating-store.ts`
- Create: `src/server/publication-anchor.ts`
- Create: `src/server/publication-anchor.test.ts`
- Modify: `src/server/container.ts`
- Modify: `src/server/canary-service.ts`
- Modify: `src/domain/types.ts`
- Test: extend `src/server/canary-service.test.ts`

The client chooses `postId = crypto.randomUUID()` and `publishedAt = new Date().toISOString()` before the wallet request. It computes the existing release signature over
`publishAuthorizationPayload({ reportId, reportHash, publicPackageHash })`, builds the complete `ReleasedReportArtifact`, hashes it, and sends that digest through `buildPublishAnchorInvoke`. If anchoring was accepted but the publish POST failed, retry reuses the same ID, timestamp, signature, artifact bytes, digest, and accepted transaction hash; it must not submit a second `publish_report`. Only a failed/reverted anchor may be resubmitted with the same artifact.

The server validates route report ID, organization ID, report hash, author public key, confirmation kind, timestamp, package, existing release signature, and artifact digest. It persists the client's exact `postId` and `publishedAt`; it never generates replacements after anchoring. Replicate the complete released artifact, not the bare package, then remove the transitional bare-package method from the content-store interface and adapters.

Add this seam to `src/server/ports.ts`:

```ts
interface PublicationAnchorVerifier {
  verifyReportPublished(input: {
    transactionHash: string;
    helperAddress: string;
    reportIdHash: string;
    artifactSha256: string;
    authorPublicKeyHash: string;
  }): Promise<
    | { status: "accepted"; reportSequence: number }
    | { status: "pending" | "failed"; reason?: string }
  >;
}
```

Implement a Starknet RPC adapter in `publication-anchor.ts` that fetches the receipt, requires acceptance, checks event emitter equals the configured helper, and requires exactly one matching `ReportPublished` event in the new three-key shape. It returns the exact safe zero-based `reportSequence`, which the service persists as `anchorReportSequence`. A transaction-hash string without that event is never accepted. Inject the adapter through `CanaryServiceFactoryOptions`/container; use an explicit demo adapter only in demo mode.

In real mode, missing/pending/reverted anchors may be retained with `publicationStatus` for exact-artifact retry, but `listFeed` filters them out. Once a report is anchored, the same artifact plus same accepted transaction is idempotent; any different post ID, timestamp, artifact digest, or transaction for that report returns deterministic `DUPLICATE_REPORT_PUBLICATION` and never replaces the first record. A mismatched accepted event is a hard failure and never canonical. `listFeed` uses the latest `FinalizedSignalReader` snapshot for votes, tips, `tipsOpen`, and rankings only when `anchorReportSequence < reportCount`; reports at or beyond that exclusive frontier receive the deterministic initial signal state. Demo mode may continue its local live-state feed with an explicit non-verifiable status.

Tests cover client-selected value reuse, accepted-transaction retry without a second wallet call, server refusal to regenerate values, exact artifact digest validation, wrong helper/event/digest/hash rejection, more than one matching receipt event rejection, pending-anchor exclusion, exact idempotent retry, deterministic conflicting duplicate rejection, retry to anchored, bare transaction-hash rejection, live-signal exclusion before a finalized batch, finalized snapshot inclusion, and demo-only local behavior.

Run the focused tests, then `yarn typecheck && yarn test`. Commit `feat: require verified report anchors for the canonical feed`.

---

## Phase 5 — The open rebuild path

### Task 12: Rebuild the complete feed from RPC and IPFS

**Files:**

- Create: `src/domain/rebuild.ts`
- Create: `src/domain/rebuild.test.ts`
- Create: `scripts/rebuild-feed.ts`
- Modify: `package.json`

Add `"rebuild-feed": "tsx scripts/rebuild-feed.ts"`. Its flags are `--rpc-url`, required `--helper-address`, `--ipfs-gateway` (default `https://ipfs.io`), and `--out` (default `feed.json`). No Canary endpoint or organization DTO is an input.

The network wrapper paginates `ReportPublished` and `BatchAnchored` events from the configured helper and reads its operator attestation public key view. The pure core:

1. derives each report artifact CID from its event digest, fetches exact bytes, verifies raw SHA-256 and canonical re-encoding, parses `ReleasedReportArtifact`, checks raw report ID/author key against event hashes, rejects the entire rebuild deterministically with `DUPLICATE_REPORT_PUBLICATION` if any `report_id_hash` occurs twice, and verifies the existing author release signature;
2. derives signed-batch artifact CIDs, verifies exact bytes and every event digest, verifies sequence plus emitted previous-digest continuity over full signed artifacts, and verifies attestations using the helper's public key and `CANARY_SIGNAL_BATCH_ATTESTATION_V1` message;
3. verifies every included wallet vote signature using the existing typed-data scheme and rejects duplicates or votes for unknown posts;
4. combines **all** verified report artifacts with the latest fully verified signed batch snapshot, using signals only for zero-based report sequences below its exclusive `reportCount` and defaulting the remainder to empty/open signals, then computes all DTO fields and sorting via the existing ranking functions/tie-breakers.

The acceptance fixture must deep-equal `CanaryService.listFeed` at the same accepted report-anchor set and finalized batch ledger boundary for every sort mode. Include adversarial cases for duplicate report hashes (including different raw IDs colliding to the same event hash), noncanonical bytes, substituted raw IDs, invalid author/attestation/vote signatures, event digest mismatch, batch gaps/rewrites, missing/mutated vote `chainId`, and a valid old snapshot with newer unanchored repository votes.

Run `yarn tsx --test src/domain/rebuild.test.ts`, then `yarn typecheck`. Commit `feat: rebuild the verified public feed from chain and IPFS`.

### Task 13: Rebuild specification

**Files:**

- Create: `docs/rebuild-spec.md`

Document for a stranger: exact canonical-byte rule; both artifact schemas; report and batch event shapes; SHA-256-to-raw-CID derivation; the exact `CANARY_PUBLISH:V1` domain hash; contract one-time use of `report_id_hash`; contiguous zero-based report sequences and exclusive nondecreasing batch frontiers; deterministic duplicate-event rejection; `starknetKeccak` checks for raw report ID/author key; the unchanged author release payload; voter typed data including persisted `chainId`; the precise operator attestation message; operator public-key view; full signed-artifact chain rule; finalized-snapshot semantics; deterministic defaults for reports outside that snapshot frontier; ranking formulas and tie-breakers; and the `yarn rebuild-feed --helper-address …` command.

State that reports/votes are verified while bucketed tip aggregates and `tipsOpen` are Canary-operator-attested. Do not call them organization-signed. Do not state a publication helper is deployed unless `cairo/address.md` contains a deployment explicitly labeled for this helper with network and constructor evidence. Otherwise the spec must say there is no recorded deployment and require `--helper-address`; never invent a placeholder address.

Run `rg -n "organization-signed|five arguments|previous_(high|low)|deployed helper address" docs/rebuild-spec.md` and inspect any match. Commit `docs: specify independent public feed rebuilding`.

---

## Phase 6 — UI truthfulness and final gate

### Task 14: Surface verification state and public-vote notice

**Files:**

- Modify: `src/server/canary-service.ts`
- Modify: `src/domain/types.ts`
- Modify: feed/post UI under `src/features/canary/CanaryApp.tsx` and `src/app/post`
- Test: `src/app/api/feed/route.test.ts`
- Test: extend relevant feature tests

Public post DTOs expose the released-artifact CID and anchor metadata
`{ transactionHash?, replication, verification: "anchored" | "local-demo" }`.
Real canonical DTOs are always event-verified; pending/failed rows stay out of the public feed. Show “Verify independently” with the artifact CID, transaction hash, and helper explorer link. Demo output must say local/non-verifiable.

Before wallet vote signing, show: “Votes are public: your wallet address and signature are published for independent verification.” Keep wallet identities out of ordinary post DTOs; only the batch artifact exposes them.

Run focused tests, then `yarn run check`. Commit `feat: show public feed verification provenance`.

### Task 15: README and final verification

**Files:**

- Modify: `README.md`

Add a “Decentralized availability” section covering the two artifacts, canonical bytes, finalized-only real feed, configuration, public operator-key view, `anchor-batch` operator runbook, publication retry semantics, `rebuild-feed` usage, and public-vote/privacy boundaries. State tips are operator-attested and reports/votes are signature-verifiable. Do not claim a deployed publication address without an explicit deployment record.

Run the full TypeScript/app gate with `yarn run check`. Verify Cairo with Scarb 2.18.0 using `cd cairo && asdf exec scarb test`. Then run `git diff --check` and search the plan/spec/README for non-colon publication-domain variants, obsolete five-argument `anchor_batch`, bare-package anchoring, organization-key attestation, and real-mode optional-anchor claims. Commit `docs: document decentralized availability architecture and runbook`.

---

## Explicitly out of scope (do not build)

- On-chain vote submission, permissionless batch anchoring, Arweave, snapshot P2P distribution, migration of legacy votes into provable batches, or deployment of Cairo from the app runtime.
- Replication of encrypted envelopes or raw tip/payment data.
- Treating pending/unaccepted report or batch anchors as canonical public-feed state.
