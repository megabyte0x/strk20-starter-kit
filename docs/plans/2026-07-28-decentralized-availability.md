# Decentralized Availability Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Anyone with a Starknet RPC endpoint and an IPFS gateway can rebuild and verify Canary's entire public feed without trusting Canary's server.

**Architecture:** Released packages and hash-chained vote/tip batch files replicate to IPFS (CIDs derivable from SHA-256 digests the app already computes). A new Cairo publication helper emits `ReportPublished` and `BatchAnchored` events anchoring those digests on Starknet. A rebuild script reconstructs the feed from chain events + IPFS alone. Design doc: `docs/plans/2026-07-28-decentralized-availability-design.md`.

**Tech Stack:** TypeScript (Next.js 16, `tsx --test` node:test), starknet.js 10.4, Cairo 2.18 (Scarb + cairo_test), Kubo (IPFS) HTTP RPC.

**Conventions in this repo:**
- Tests live next to sources as `*.test.ts`, run with `yarn test` (all) or `yarn tsx --test <file>` (one file). Node's built-in `node:test` + `node:assert/strict`.
- All hashes are lowercase `0x…` hex. `sha256Hex(value)` from `src/domain/canonical.ts` hashes the *canonical JSON* of a value. The content store keys files by `sha256-<64 hex chars>` (see `src/server/content-store.ts:19-20`).
- Never log or persist plaintext reports, private keys, or un-HMAC'd tip payer addresses. Encrypted envelopes must NEVER reach the IPFS path.
- Commit after every green test, message style: `feat:`/`test:`/`docs:` prefixes.

---

## Phase 1 — Pure domain primitives (TS, no I/O)

### Task 1: CID derivation from SHA-256 digests

**Files:**
- Create: `src/domain/cid.ts`
- Test: `src/domain/cid.test.ts`

The store's `cid` field (`sha256-<hex>`) and the on-chain digest must both map deterministically to an IPFS CIDv1 (raw codec `0x55`, sha2-256 multihash, base32 multibase). This lets events carry only the digest — readers derive the CID.

**Step 1: Write the failing test**

```ts
// src/domain/cid.test.ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "./cid";

test("derives the known CIDv1 for the empty-input sha256 digest", () => {
  // sha256("") — well-known digest; CID computed with `ipfs add --cid-version=1 --raw-leaves` on empty file
  const digest = "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  assert.equal(
    cidV1FromSha256Hex(digest),
    "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
  );
});

test("accepts the content-store cid form", () => {
  const storeCid = "sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  assert.equal(
    cidV1FromSha256Hex(storeCid),
    "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
  );
});

test("splits a digest into u128 high/low felt pair", () => {
  const digest = "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
  assert.deepEqual(feltPairFromSha256Hex(digest), {
    high: "0xe3b0c44298fc1c149afbf4c8996fb924",
    low: "0x27ae41e4649b934ca495991b7852b855",
  });
});

test("rejects malformed digests", () => {
  assert.throws(() => cidV1FromSha256Hex("0x1234"));
  assert.throws(() => feltPairFromSha256Hex("not-a-digest"));
});
```

**Step 2:** Run `yarn tsx --test src/domain/cid.test.ts` — expect FAIL (module not found).

**Step 3: Implement**

```ts
// src/domain/cid.ts
const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

function normalizeDigest(input: string): string {
  const hex = input.startsWith("sha256-") ? input.slice("sha256-".length) : input.replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new Error("Expected a 32-byte lowercase SHA-256 hex digest");
  }
  return hex;
}

function base32Lower(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

/** CIDv1: multibase 'b' + base32(0x01 cidv1, 0x55 raw, 0x12 0x20 sha2-256 multihash, digest). */
export function cidV1FromSha256Hex(digest: string): string {
  const hex = normalizeDigest(digest);
  const bytes = new Uint8Array(4 + 32);
  bytes.set([0x01, 0x55, 0x12, 0x20], 0);
  for (let i = 0; i < 32; i += 1) bytes[4 + i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return `b${base32Lower(bytes)}`;
}

/** SHA-256 exceeds felt252; the helper expects it as a u128 (high, low) pair. */
export function feltPairFromSha256Hex(digest: string): { high: string; low: string } {
  const hex = normalizeDigest(digest);
  return { high: `0x${hex.slice(0, 32)}`, low: `0x${hex.slice(32)}` };
}
```

**Step 4:** Run `yarn tsx --test src/domain/cid.test.ts` — expect all PASS. (If the empty-file CID constant fails, verify locally: `printf '' | ipfs add --cid-version=1 --raw-leaves -Q` or trust the multiformats spec computation; fix the constant only with verified output — never bend the implementation to a guessed constant.)

**Step 5:** `git add src/domain/cid.ts src/domain/cid.test.ts && git commit -m "feat: derive IPFS CIDv1 and felt pairs from sha256 digests"`

### Task 2: Hash-chained signal batches

**Files:**
- Create: `src/domain/batches.ts`
- Test: `src/domain/batches.test.ts`

One batch stream (kind `canary-signal-v1`) carries public vote records and operator-attested tip aggregates. Each batch embeds the previous batch's digest, forming a tamper-evident chain.

**Step 1: Write the failing test**

```ts
// src/domain/batches.test.ts
import assert from "node:assert/strict";
import { test } from "node:test";
import { sha256Hex } from "./canonical";
import { buildSignalBatch, verifyBatchChain, type SignalBatch } from "./batches";

const vote = {
  postId: "post-1",
  direction: "up" as const,
  intentId: "intent-1",
  walletAddress: "0xabc",
  signature: ["0x1", "0x2"],
  chainId: "SN_SEPOLIA",
  updatedAt: "2026-07-28T00:00:00.000Z",
};

const tips = [{ postId: "post-1", tipBoost: 3, walletTipPoints: [1, 2] }];

test("first batch has sequence 0 and null previous digest", () => {
  const batch = buildSignalBatch({
    previous: null,
    votes: [vote],
    tipAggregates: tips,
    generatedAt: "2026-07-28T01:00:00.000Z",
  });
  assert.equal(batch.version, "canary-signal-v1");
  assert.equal(batch.sequence, 0);
  assert.equal(batch.previousBatchSha256, null);
});

test("chained batch references predecessor digest and increments sequence", () => {
  const first = buildSignalBatch({ previous: null, votes: [], tipAggregates: [], generatedAt: "2026-07-28T01:00:00.000Z" });
  const second = buildSignalBatch({
    previous: first,
    votes: [vote],
    tipAggregates: tips,
    generatedAt: "2026-07-28T02:00:00.000Z",
  });
  assert.equal(second.sequence, 1);
  assert.equal(second.previousBatchSha256, sha256Hex(first));
  assert.deepEqual(verifyBatchChain([first, second]), { valid: true });
});

test("chain verification detects rewrites and gaps", () => {
  const first = buildSignalBatch({ previous: null, votes: [], tipAggregates: [], generatedAt: "2026-07-28T01:00:00.000Z" });
  const second = buildSignalBatch({ previous: first, votes: [vote], tipAggregates: [], generatedAt: "2026-07-28T02:00:00.000Z" });
  const tampered: SignalBatch = { ...first, votes: [vote] };
  assert.equal(verifyBatchChain([tampered, second]).valid, false);
  assert.equal(verifyBatchChain([second]).valid, false); // sequence 1 without predecessor
});
```

**Step 2:** Run `yarn tsx --test src/domain/batches.test.ts` — expect FAIL.

**Step 3: Implement**

```ts
// src/domain/batches.ts
import { sha256Hex } from "./canonical";

export interface PublicVoteRecord {
  postId: string;
  direction: "up" | "down";
  intentId: string;
  walletAddress: string;
  signature: string[];
  chainId: string;
  updatedAt: string;
}

export interface TipAggregate {
  postId: string;
  tipBoost: number;
  walletTipPoints: number[];
}

export interface SignalBatch {
  version: "canary-signal-v1";
  sequence: number;
  previousBatchSha256: string | null;
  generatedAt: string;
  votes: PublicVoteRecord[];
  tipAggregates: TipAggregate[];
}

export function buildSignalBatch(input: {
  previous: SignalBatch | null;
  votes: PublicVoteRecord[];
  tipAggregates: TipAggregate[];
  generatedAt: string;
}): SignalBatch {
  return {
    version: "canary-signal-v1",
    sequence: input.previous ? input.previous.sequence + 1 : 0,
    previousBatchSha256: input.previous ? sha256Hex(input.previous) : null,
    generatedAt: input.generatedAt,
    votes: input.votes,
    tipAggregates: input.tipAggregates,
  };
}

export function verifyBatchChain(batches: SignalBatch[]): { valid: boolean; reason?: string } {
  for (let i = 0; i < batches.length; i += 1) {
    const batch = batches[i];
    if (i === 0) {
      if (batch.sequence !== 0 || batch.previousBatchSha256 !== null) {
        return { valid: false, reason: `batch ${batch.sequence} is not a chain head` };
      }
      continue;
    }
    const previous = batches[i - 1];
    if (batch.sequence !== previous.sequence + 1) {
      return { valid: false, reason: `sequence gap at ${batch.sequence}` };
    }
    if (batch.previousBatchSha256 !== sha256Hex(previous)) {
      return { valid: false, reason: `digest mismatch at ${batch.sequence}` };
    }
  }
  return { valid: true };
}
```

**Step 4:** Run `yarn tsx --test src/domain/batches.test.ts` — expect PASS.

**Step 5:** `git add src/domain/batches.ts src/domain/batches.test.ts && git commit -m "feat: hash-chained public signal batches"`

### Task 3: Publication anchoring calldata descriptor

**Files:**
- Create: `src/contracts/canaryPublication.ts`
- Test: `src/contracts/canaryPublication.test.ts`
- Reference: `src/contracts/canaryCommitment.ts` (mirror its style exactly — domain tag, starknetKeccak encoding rules, wallet placeholder notes)

Defines `CANARY_PUBLISH_V1` domain tag, the `privacy_invoke` calldata order for `publish_report` (mirroring the commitment encoding at `src/contracts/canaryCommitment.ts:23-41`: domain hash, `starknetKeccak(reportId)`, package digest as high/low from Task 1, `starknetKeccak(authorPublicKey)`, token, amount, `${poolAddress}`, `${openNoteIds[0]}` placeholders), and the `anchor_batch` external call shape `(sequence, batch_sha256_high, batch_sha256_low, previous_high, previous_low)`. Test: encoding of a fixture report produces the expected felts (compute expected values in the test with `hash.starknetKeccak` from starknet.js, same as `src/contracts/canaryCommitment.test.ts` does).

Steps: failing test → run (`yarn tsx --test src/contracts/canaryPublication.test.ts`) → implement → pass → commit `feat: publication helper calldata descriptor`.

---

## Phase 2 — Cairo publication helper

### Task 4: Publication helper contract

**Files:**
- Create: `cairo/src/publication.cairo`
- Modify: `cairo/src/lib.cairo` (add `pub mod publication;`)
- Test: `cairo/tests/publication_test.cairo` (register it the same way `cairo/tests/commitment_validation_test.cairo` is registered)

**Reference skeletons (read before writing):**
- `https://github.com/Akashneelesh/strk20-starter-kit` → `cairo/src/lib.cairo` — the `privacy_invoke` helper shape WITH an event block, the pool-caller assertion, and the `OpenNoteDeposit` return struct. Copy that struct's exact field layout from the starter kit; do not invent it.
- `https://github.com/Akashneelesh/awesome-strk20` → `pocs/escrow-helper/src/escrow.cairo` — enum-multiplexed verbs and versioned domain tags (`'ESCROW_COMMITMENT_TAG:V1'` pattern).

**Contract surface:**

```cairo
// Storage: pool address (immutable via constructor), operator address,
// next_batch_sequence: u64, last_batch_hash: (u128, u128).
#[event] ReportPublished {
    #[key] report_id_hash: felt252,
    package_sha256_high: u128,
    package_sha256_low: u128,
    author_public_key_hash: felt252,
}
#[event] BatchAnchored {
    #[key] sequence: u64,
    batch_sha256_high: u128,
    batch_sha256_low: u128,
    previous_batch_hash_high: u128,
    previous_batch_hash_low: u128,
}

// Called by the pool only (assert caller == pool). Validates all fields nonzero
// (mirror cairo/src/commitment.cairo::is_valid_commitment), emits ReportPublished,
// returns the open-note span exactly as the starter-kit skeleton does.
fn privacy_invoke(...)

// Called by the operator only. Asserts sequence == next_batch_sequence and the
// provided previous hash equals last_batch_hash (0,0 for the first batch);
// emits BatchAnchored, advances storage.
fn anchor_batch(sequence: u64, batch_sha256_high: u128, batch_sha256_low: u128)
```

**Tests (cairo_test, follow `cairo/tests/commitment_validation_test.cairo` style):** valid publish emits event fields intact; zero-field publish rejected; `anchor_batch` from non-operator panics; out-of-order sequence panics; chain state advances (`last_batch_hash` equals anchored digest after call).

Run: `cd cairo && scarb test` — expect PASS. Commit `feat: Cairo publication helper with ReportPublished and BatchAnchored events`.

**Note:** deployment itself (declare/deploy to Sepolia, funding the operator account) is an operator action recorded in `cairo/address.md`, not a plan task. The app reads the address from env (Task 7).

---

## Phase 3 — Server: replication + public vote persistence

### Task 5: IPFS content store (Kubo RPC)

**Files:**
- Create: `src/server/ipfs-store.ts`
- Test: `src/server/ipfs-store.test.ts`
- Modify: `src/server/ports.ts` (add `ReplicationTarget` interface: `putBytes(bytes: Uint8Array): Promise<{ cid: string }>`)

`KuboReplicationTarget` posts multipart to `{apiUrl}/api/v0/add?cid-version=1&raw-leaves=true&hash=sha2-256&pin=true` using global `fetch`/`FormData` (Node 20+, no new deps). After upload it derives the expected CID with `cidV1FromSha256Hex` over the raw bytes' sha256 and **throws on mismatch** — a gateway returning a different CID means the bytes were transformed, which would break chain verification.

Test with a stubbed `fetch` (inject via constructor option, repo style is constructor DI — see `HttpCommitmentVerifier` in `src/server/adapters.ts`): success path returns matching CID; mismatched CID from server throws; network error propagates. Commit `feat: Kubo IPFS replication target with CID verification`.

### Task 6: Replicating content store + status ledger

**Files:**
- Create: `src/server/replicating-store.ts`
- Test: `src/server/replicating-store.test.ts`
- Modify: `src/server/container.ts:38` (wrap `LocalContentAddressedStore` when `CANARY_IPFS_API_URL` is set)

`ReplicatingContentStore implements ContentStore`:
- `putEncryptedEnvelope` → **local only, always**. Write a test asserting the replication target is never called for envelopes — this is the design's hard privacy invariant.
- `putPublicPackage` → local first (source of truth, must succeed), then best-effort replicate; failures are recorded, never thrown.
- Status ledger at `<dataDir>/replication.json` (atomic write via temp-file + rename, copy the pattern from `src/server/file-repository.ts:56-64`): `{ [cid]: { state: "pending" | "replicated" | "failed", attempts, lastError?, updatedAt } }`, plus `retryPending()` invoked opportunistically on each put.

Tests: envelope never replicates; package replicates and ledger records `replicated`; target failure records `failed` and does not reject the publish; retry flips `failed` → `replicated`. Commit `feat: replicate released packages to IPFS with status ledger`.

### Task 7: Container + env wiring

**Files:**
- Modify: `src/server/container.ts` (env: `CANARY_IPFS_API_URL`, `CANARY_PUBLICATION_HELPER_ADDRESS`; wire `ReplicatingContentStore`; expose helper address through `CanaryServiceFactoryOptions` for DTOs)
- Modify: `.env.example` (document new vars incl. `NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS`, `CANARY_OPERATOR_*` from Task 10)
- Test: extend `src/server/canary-service.test.ts` factory helpers only as needed to keep existing suite green.

Run full gate: `yarn typecheck && yarn test`. Commit `feat: wire IPFS replication into the service container`.

### Task 8: Persist public vote records

**Files:**
- Modify: `src/domain/types.ts:76-83` (`VoteRecord` gains optional `voterAddress?: string`, `intentId?: string`, `signature?: string[]`)
- Modify: `src/server/canary-service.ts:336-387` (`vote()` stores them on insert and update; `walletId` HMAC stays the dedupe key)
- Test: extend `src/server/canary-service.test.ts` vote cases

The fields are optional so existing `.canary/data` state loads unchanged (schemaVersion stays 1); pre-existing votes simply can't join provable batches. **Check `toPublicPost` (`src/server/canary-service.ts:683`) and the DTO tests: voter addresses must NOT appear in per-post public DTOs** — they become public only through signal batches, which is the disclosure surface the design approved. Commit `feat: persist voter address and signature for public signal batches`.

### Task 9: Batch assembly from repository state

**Files:**
- Create: `src/server/signal-batches.ts`
- Test: `src/server/signal-batches.test.ts`

`assembleSignalBatch(state: DatabaseState, previous: SignalBatch | null, now: string)`:
- votes: all `VoteRecord`s having the Task 8 fields, mapped to `PublicVoteRecord` (skip legacy rows).
- tipAggregates: reuse the exact ranking pipeline (`src/domain/ranking.ts` — same functions `toPublicPost` uses) to emit per-post `tipBoost` and `walletTipPoints`. Never raw amounts, wallet HMACs, or transaction hashes — assert this in a test that feeds a tip-rich state and greps the canonical JSON for the forbidden values.

Commit `feat: assemble public signal batches from repository state`.

---

## Phase 4 — On-chain anchoring flows

### Task 10: Operator batch-anchoring script

**Files:**
- Create: `scripts/anchor-signal-batch.ts`
- Test: `src/server/signal-batches.test.ts` already covers assembly; script logic is thin orchestration — extract anything testable into `signal-batches.ts`.
- Modify: `package.json` (script `"anchor-batch": "tsx scripts/anchor-signal-batch.ts"`)

Flow: load state via `FileRepository` → load previous batch from the batch ledger (`<dataDir>/batches/` where each finalized batch JSON is stored) → `assembleSignalBatch` → write to CAS + replicate via the Task 5 target → sign batch digest with `CANARY_OPERATOR_SIGNING_PRIVATE_KEY` (starknet.js `ec.starkCurve.sign`; the corresponding public key goes into `/api/organizations` DTO so verifiers can check attestations) → submit `anchor_batch(sequence, high, low)` with a starknet.js `Account` (`CANARY_OPERATOR_ACCOUNT_ADDRESS`/`CANARY_OPERATOR_ACCOUNT_PRIVATE_KEY`, `CANARY_RPC_URL`) → wait for acceptance, print tx hash. Idempotent: if the contract's `next_batch_sequence` is ahead, exit 0 with "already anchored". Commit `feat: operator script to build, replicate, and anchor signal batches`.

### Task 11: Anchor report publication in the release flow

**Files:**
- Modify: `src/features/wallet/strk20.ts` (add `buildPublishAnchorInvoke` beside the existing commitment invoke builder, using Task 3's descriptor; same wallet placeholder mechanics)
- Modify: `src/features/canary/flow.ts` (release step: request the wallet `privacy_invoke` anchor, then include `anchorTransactionHash` in the publish POST; demo mode short-circuits exactly like the submit-time commitment does)
- Modify: `src/server/canary-service.ts:246` (`publishReport` accepts optional `anchorTransactionHash`, stored as `PostRecord.anchorTransactionHash?`), `src/domain/types.ts:64-74`, publish route validation in `src/app/api/reports/[reportId]/`
- Tests: `src/features/wallet/strk20.test.ts`, `src/features/canary/flow.test.ts`, `src/server/canary-service.test.ts`

Follow the existing submit-time commitment flow as the template for every decision (naming, demo behavior, error surfaces). Anchoring is additive: publish succeeds without it (recorded as unanchored; UI shows status). Commit `feat: anchor public release on-chain via publication helper`.

---

## Phase 5 — The open rebuild path (the point of it all)

### Task 12: Rebuild script

**Files:**
- Create: `scripts/rebuild-feed.ts`
- Create: `src/domain/rebuild.ts` (testable core) + `src/domain/rebuild.test.ts`
- Modify: `package.json` (script `"rebuild-feed": "tsx scripts/rebuild-feed.ts"`)

Inputs (flags): `--rpc-url`, `--helper-address`, `--ipfs-gateway` (default `https://ipfs.io`), `--out feed.json`.

`src/domain/rebuild.ts` core, fully unit-tested against fixtures (no network in tests):
1. Given `ReportPublished` events → derive package CIDs (`cidV1FromSha256Hex`), fetch bytes, check sha256, verify author signature against `author_public_key_hash`.
2. Given `BatchAnchored` events → fetch batches, `verifyBatchChain`, verify operator attestation signature, verify every vote's account signature shape, recount `netVotes`, apply `tipBoost`, recompute `supportScore`/`hotScore` with the SAME functions from `src/domain/ranking.ts`.
3. Emit feed JSON; **the acceptance test asserts it deep-equals what `CanaryService.listFeed` returns for the same fixture state** — byte-for-byte parity is the "server is just one reader" proof.

The script wraps the core with starknet.js `RpcProvider.getEvents` pagination and gateway fetches. Commit `feat: rebuild the public feed from chain events and IPFS alone`.

### Task 13: Rebuild spec document

**Files:**
- Create: `docs/rebuild-spec.md`

Document, precisely enough for a stranger with no access to this repo: event shapes and the deployed helper address, digest→CID derivation, batch format + chain rule, all three signature schemes (author package, voter typed-data, operator attestation), ranking formulas (copy from README), and the one-command usage of `yarn rebuild-feed`. State plainly what is proven (reports, votes) vs attested (tip aggregates) and why. Commit `docs: public feed rebuild specification`.

---

## Phase 6 — UI truthfulness

### Task 14: Surface replication status, CIDs, and the votes-are-public notice

**Files:**
- Modify: `src/server/canary-service.ts:683` (`toPublicPost` gains `packageCid` (CIDv1 string) and `anchor: { transactionHash?, replication: "replicated" | "pending" | "failed" | "unanchored" }`), `src/domain/types.ts` (DTO)
- Modify: post page + feed components under `src/app/post` / `src/app/components` to show "Verify independently" (CID + helper explorer link from `src/contracts/canaryPublication.ts`)
- Modify: the voting UI component (find via `grep -rn "vote" src/app/components src/features/canary/CanaryApp.tsx`) — add the notice: "Votes are public: your wallet address and signature are published for independent verification."
- Tests: `src/app/api/feed/route.test.ts` DTO shape; existing redaction tests must stay green (voter addresses still absent from DTOs).

Run the full gate `yarn check`. Commit `feat: show anchoring status, CIDs, and public-vote notice`.

### Task 15: README + final verification

**Files:**
- Modify: `README.md` (new "Decentralized availability" section: architecture, env vars, operator runbook for `anchor-batch`, `rebuild-feed` usage; update the privacy-boundary section for public votes)

Final gate: `yarn check` and `cd cairo && scarb test` both green. Commit `docs: document decentralized availability architecture and runbook`.

---

## Explicitly out of scope (do not build)

- On-chain vote submission, permissionless batch anchoring, Arweave, snapshot P2P distribution, migrating legacy votes into provable batches, deploying Cairo from this app's runtime.
