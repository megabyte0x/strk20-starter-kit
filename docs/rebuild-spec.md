# Independent public feed rebuild specification

This document defines how to reconstruct Canary's canonical public feed without
using a Canary API, Canary repository, organization registry, or other trusted
server state. A verifier needs only:

- a Starknet RPC URL with the complete relevant event history;
- an IPFS gateway; and
- the explicitly supplied Canary publication-helper address.

There is no recorded deployment of the Canary publication helper in this
repository. `cairo/address.md` contains an unlabeled class hash and mainnet
address, but it does not identify that address as this helper or record its
network-specific constructor inputs. An independent verifier must not infer a
helper address from that file and must require `--helper-address`.

## Reference command

```bash
yarn rebuild-feed --rpc-url <RPC_URL> --helper-address <ADDRESS> [--ipfs-gateway <URL>] [--out <FILE>]
```

`--rpc-url` and `--helper-address` are required. `--ipfs-gateway` defaults to
`https://ipfs.io`, and `--out` defaults to `feed.json`. The reference command
produces pretty-printed JSON with one trailing newline:

```ts
interface RebuildOutput {
  posts: PublicPostDto[];
}
```

The command emits posts in Hot order. The pure rebuild rule also defines New
order below. No output file is written unless every event, artifact, signature,
chain link, and feed invariant passes.

## Canonical bytes, SHA-256, CID, and digest limbs

`canonicalJson(value)` recursively processes a JSON value as follows:

1. preserve array order and recursively process each element;
2. for every object, omit properties whose value is `undefined`, sort keys in
   ascending UTF-16 code-unit order (ECMAScript `<` string comparison — for the
   ASCII keys used by every Canary artifact this equals byte order; never a
   locale-sensitive collation), and recursively process each value; and
3. serialize the result with `JSON.stringify` and no added whitespace.

Canonical artifact bytes are exactly the UTF-8 encoding of that string. There
is no byte-order mark and no trailing newline. Let
`digestBytes = SHA-256(canonicalBytes)`. Its canonical hexadecimal form is
lowercase `0x` followed by exactly 64 hexadecimal digits. This same 32-byte
value is the local artifact digest, the digest carried by the raw CIDv1, and the
value split across the on-chain event limbs.

The raw CIDv1 is constructed from these bytes:

```text
0x01 || 0x55 || 0x12 || 0x20 || digestBytes
 CIDv1   raw   sha2-256  32-byte length
```

Base32-encode that byte string with the lowercase RFC 4648 alphabet and no
padding, then prefix it with multibase `b`. This is the CID passed to the IPFS
gateway.

The on-chain digest pair splits the 32-byte SHA-256 at byte 16:

```text
high = unsigned_big_endian(digestBytes[0..16])   // u128
low  = unsigned_big_endian(digestBytes[16..32])  // u128
digestHex = "0x" || hex(high).padStart(32, "0") || hex(low).padStart(32, "0")
```

For every fetched report or batch artifact, the verifier must:

1. derive the raw CIDv1 from the event digest and fetch the exact bytes;
2. require SHA-256 of the fetched bytes to equal the event digest;
3. decode with fatal UTF-8 validation and parse JSON;
4. require the exact schema for that artifact; and
5. canonicalize the parsed value and require byte-for-byte equality with the
   fetched bytes.

Whitespace, reordered keys, a trailing newline, duplicate JSON keys, invalid
UTF-8, or another noncanonical encoding therefore fails the entire rebuild.

## Exact artifact schemas

All objects below have exactly the listed own enumerable fields unless a field
is marked optional. Extra fields are invalid.

```ts
interface StarkSignature {
  r: string;
  s: string;
}

interface PublicEvidence {
  label: string;
  url?: string;
  content?: string;
}

interface PublicReportPackage {
  title: string;
  summary: string;
  body: string;
  evidence: PublicEvidence[];
}

interface ReleasedReportArtifact {
  version: "canary-released-report-v1";
  postId: string;
  reportId: string;
  organizationId: string;
  reportHash: string;
  authorPublicKey: string;
  releaseSignature: StarkSignature;
  publishedAt: string;
  confirmationKind: "chain" | "demo";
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

interface TipAggregate {
  postId: string;
  tipBoost: number;
  walletTipPoints: number[];
  tipsOpen: boolean;
}

interface SignalBatch {
  sequence: number;
  reportCount: number;
  previousBatchSha256: string | null;
  generatedAt: string;
  votes: PublicVoteRecord[];
  tipAggregates: TipAggregate[];
}

interface SignedSignalBatchArtifact {
  version: "canary-signed-signal-batch-v1";
  batch: SignalBatch;
  attestation: StarkSignature;
}
```

The implemented structural constraints are:

- `postId`, `reportId`, `organizationId`, `intentId`, and `chainId` match
  `[A-Za-z0-9][A-Za-z0-9._:-]{0,159}`.
- Timestamps use exactly `YYYY-MM-DDTHH:mm:ss.sssZ` and round-trip through an
  ISO timestamp parser.
- `reportHash` and signature `r` and `s` are canonical felts: lowercase minimal
  `0x0` or `0x[1-9a-f][0-9a-f]*`, with at most 66 total characters (`0x` plus
  at most 64 hexadecimal digits).
- `authorPublicKey` is a lowercase `0x` hexadecimal string with at most 132
  total characters. `walletAddress` is a lowercase `0x` hexadecimal string;
  during rebuild it must also normalize to a nonzero Stark field element.
- A wallet signature contains 2 through 64 canonical felts.
- A public package has title length 1–180, summary length 1–2,000, body length
  1–250,000, and at most 50 evidence entries. Evidence labels have length
  1–180; optional URL and content lengths are 1–2,048 and 1–100,000
  respectively; at least one of URL or content is present.
- `sequence` and `reportCount` are nonnegative safe integers. The supported
  artifact, rebuilder, and operator range is therefore at most
  `Number.MAX_SAFE_INTEGER`, even though the corresponding on-chain fields are
  u64. A non-null `previousBatchSha256` is lowercase `0x` plus 64 hexadecimal
  digits.
- `tipBoost` is finite and nonnegative. Every `walletTipPoints` entry is an
  integer from 0 through 5. Tip rows are unique by `postId`.

Although `ReleasedReportArtifact` represents both runtime modes, an on-chain
canonical rebuild accepts only `confirmationKind: "chain"`.

## Event discovery and exact event shapes

Query both event streams from block number `0` through `latest`, setting the
RPC event-filter `address` to the supplied helper and `keys` to the exact event
selector. Follow every continuation token. The reference implementation uses
pages of 100, rejects a repeated token, and fails after 10,000 pages rather than
silently truncating history. Provider page order is not authoritative.

Every accepted event must include its RPC `block_number` as a nonnegative safe
JSON integer. Missing, string-encoded, fractional, negative, or unsafe block
numbers are invalid. Preserve this canonical block number unchanged on every
`ReportPublished` and `BatchAnchored` event passed into the pure rebuild; the
report and batch chronology checks depend on that provenance; snapshot membership
is bound by report sequence and the exclusive report-count frontier.

The event selectors are:

```text
ReportPublished = 0x1475bbca4648670d178ca8e161ea88103779fd69eb2186d2b8f4fd8712f1532
BatchAnchored   = 0x22bdc51ddf143e4381e33dac6756446090c746a801c5db7f663aaeef2e885f1
```

Each RPC event's `from_address` must numerically equal the configured helper.
RPC event felts follow the JSON-RPC `FELT` grammar (a `0x`/`0X` prefix and
hexadecimal digits, which may be uppercase or zero-padded); a verifier
numerically normalizes each felt to minimal lowercase form before use and
rejects values outside the Stark field. Keys and data have exact lengths and
positions:

```text
ReportPublished
  keys = [ReportPublished selector, report_sequence, report_id_hash]
  data = [artifact_sha256_high, artifact_sha256_low, author_public_key_hash]

BatchAnchored
  keys = [BatchAnchored selector, sequence]
  data = [
    report_count,
    batch_sha256_high,
    batch_sha256_low,
    previous_batch_sha256_high,
    previous_batch_sha256_low
  ]
```

Report sequence and batch report count are encoded as u64 on chain; the report
sequence is the immutable zero-based index assigned by the helper. The reference
artifact, rebuilder, and operator reject either value above
`Number.MAX_SAFE_INTEGER`. Report digest limbs are u128. Batch sequence is u64,
and all four batch digest limbs are u128. Reconstruct each SHA-256 with the
padded big-endian rule above.
Reject malformed pages, events from another emitter, wrong selectors, extra or
missing fields, out-of-range values, duplicate batch sequences, sequence gaps,
or noncanonical batch event numbers.

Preserve each accepted `ReportPublished` event's canonical nonzero
`transaction_hash`. It is public provenance for the report anchor and is not
part of the artifact digest or author-signature payload.

## Publication domain and report verification

The publication domain string is exactly:

```text
CANARY_PUBLISH:V1
```

Its Cairo domain felt is:

```text
0xe75efc8c2cad0fa1d85bbdd4220ed5b900b7dc26e3e55b5d60a9768f826b8d
```

The alternative spelling `CANARY_PUBLISH_V1` is invalid. The helper's
`privacy_invoke` checks this felt before consuming a publication.

The helper stores `published_report_ids[report_id_hash]`. A successful first
publication sets that value before its external token approval; a reverted
transaction rolls the state change back atomically. A later successful call for
the same hash is rejected by the helper.

Independently, a rebuild must normalize the entire `ReportPublished` set, require
one contiguous zero-based report-sequence history with nondecreasing block
numbers (same-block reports are valid), and
reject every repeated `report_id_hash` with
`DUPLICATE_REPORT_PUBLICATION` before fetching any report artifact. This also
covers two different raw report IDs whose `starknetKeccak` values collide. A
rebuild never selects the first or last duplicate.

For each unique event, verify all of the following:

- the artifact bytes satisfy the exact digest, UTF-8, schema, and canonical
  re-encoding rules above;
- `artifact.confirmationKind === "chain"`;
- numeric `starknetKeccak(artifact.reportId) === report_id_hash`;
- numeric `starknetKeccak(artifact.authorPublicKey) === author_public_key_hash`;
- no accepted report artifact repeats a raw `postId`; and
- the release signature is valid for the artifact's `authorPublicKey` and the
  message hash below.

The unchanged author authorization is:

```ts
const publicPackageHash = sha256Hex(artifact.publicPackage);
const payload = publishAuthorizationPayload({
  reportId: artifact.reportId,
  reportHash: artifact.reportHash,
  publicPackageHash,
});
const releaseMessageHash = starkMessageHash(payload);
```

`publishAuthorizationPayload` returns exactly:

```ts
{
  action: "canary-public-release",
  version: 1,
  reportId,
  reportHash,
  publicPackageHash,
}
```

That author signature directly covers the report ID, report hash, and public
package digest. The on-chain event anchors the SHA-256 of the complete
`ReleasedReportArtifact`, thereby binding `postId`, `organizationId`,
`publishedAt`, `confirmationKind`, author key, signature, and the complete
public package as well.

## Signed batch continuity and operator attestation

Read the operator attestation public key only from the configured helper view:

```text
get_operator_attestation_public_key() -> felt252
```

The RPC response must be an array containing exactly one hexadecimal felt
string. The reference parser accepts a `0x`/`0X` prefix and hexadecimal digits,
then numerically normalizes the value to minimal lowercase form; it rejects zero
and values outside the Stark field. Do not obtain or override this public key
through a Canary API, environment convention, or repository row.

Sort `BatchAnchored` events by their validated numeric sequence, then require
one history beginning at sequence zero with no duplicates, gaps, or rewrites.
The preserved block numbers must be nondecreasing in sequence order; a later
batch sequence in an earlier block is invalid. Multiple batch anchors in one
block are allowed.
The event `report_count` is an exclusive report frontier. It must equal the
signed artifact's `batch.reportCount`, never decrease, never exceed the number
of known reports, and never include a report emitted in a later block. A report
and batch in the same block are valid because their exact ordering is bound by
the sequence/count frontier rather than inferred from block position.
For sequence `i`, the event's artifact digest identifies the complete
`SignedSignalBatchArtifact`, including its attestation—not merely its `batch`
member.

Continuity is exact:

- At sequence zero, `batch.previousBatchSha256` is `null`, and both event
  previous-digest limbs are zero.
- At sequence `i > 0`, let `previousSignedArtifact` be the complete accepted
  artifact at `i - 1`. Then
  `batch.previousBatchSha256 === sha256Hex(previousSignedArtifact)`, and the
  event's previous-digest limbs reconstruct that same SHA-256.
- `batch.sequence` equals the event sequence.
- The event artifact limbs reconstruct `sha256Hex(signedArtifact)`.

The operator attestation message is precisely:

```ts
const attestationMessageHash = starkMessageHash({
  action: "canary-signal-batch-attestation",
  version: 1,
  batchSha256: sha256Hex(batch),
});
```

Verify every artifact attestation with the helper-view public key. The batch
schema and complete chain validation also require unique normalized
`(postId, walletAddress)` states and unique tip rows within each snapshot. An
empty batch-event history is valid and supplies no finalized signals.

## Wallet vote verification

Verify every vote in every accepted signed snapshot, including historical
snapshots that do not supply the final displayed counts. Reject votes for an
unknown verified `postId` and reject duplicate normalized
`(postId, walletAddress)` states. Never substitute or default the persisted
`vote.chainId`.

For each artifact vote, construct exactly:

```ts
{
  domain: {
    name: "Canary",
    version: "1",
    chainId: vote.chainId,
    revision: "1",
  },
  primaryType: "Vote",
  types: {
    StarknetDomain: [
      { name: "name", type: "shortstring" },
      { name: "version", type: "shortstring" },
      { name: "chainId", type: "shortstring" },
      { name: "revision", type: "shortstring" },
    ],
    Vote: [
      { name: "postId", type: "string" },
      { name: "direction", type: "shortstring" },
      { name: "intentId", type: "string" },
    ],
  },
  message: {
    postId: vote.postId,
    direction: vote.direction,
    intentId: vote.intentId,
  },
}
```

Compute the account message hash as
`typedData.getMessageHash(typedData, vote.walletAddress)`. Through the same RPC,
call `vote.walletAddress` entrypoint `is_valid_signature` with calldata:

```text
[
  message_hash,
  signature_length,
  ...vote.signature
]
```

Encode every calldata item as its minimal felt. The response must contain
exactly one felt. Accept only `0x56414c4944` (the short string `VALID`) or `0x1`;
an RPC error, malformed response, or any other value invalidates the entire
rebuild.

## Finalized snapshot and feed projection

The accepted report set and finalized signal snapshot have separate timing:

- Include every report whose artifact passed a unique canonical
  `ReportPublished` event, regardless of the latest batch frontier.
- Verify the complete signed-batch chain and all of its wallet votes.
- Use only the latest fully verified batch's `votes` and `tipAggregates` for
  displayed signals. Historical snapshots do not accumulate.
- The latest batch is a full snapshot through its exclusive `reportCount`.
  Every report with `report_sequence < reportCount` must have exactly one
  `tipAggregates` row; all votes and aggregate rows must refer only to reports
  inside that frontier. Missing or outside-frontier rows invalidate the rebuild.
- Every report with `report_sequence >= reportCount` is outside the finalized
  snapshot, independent of block position. Use `upvotes = 0`, `downvotes = 0`,
  `netVotes = 0`, `tipBoost = 0`, `supportScore = 0`, and `tipsOpen = true`.
  This preserves deterministic service/rebuild parity when the chain event is
  visible before delayed local POST persistence.
- With no accepted batch history, every report has zero votes, zero boost, and
  open tips because there is no finalized snapshot boundary.
- Ignore later Canary repository writes or API state; they are not rebuild
  inputs and cannot change this projection.

For each report:

```text
upvotes      = count(latest votes for post with direction "up")
downvotes    = count(latest votes for post with direction "down")
netVotes     = upvotes - downvotes
tipBoost     = latest tip row's tipBoost, or 0
supportScore = netVotes + tipBoost
tipsOpen     = latest tip row's tipsOpen, or true
```

`tipBoost`, `walletTipPoints`, and `tipsOpen` are bucketed aggregates attested
by the Canary operator as part of the signed batch. They are not signatures by
an organization and are not cryptographic proofs of payment. Released reports
have author signatures, and wallet votes are independently signature-verifiable.

The Hot score is the implemented Reddit-style function:

```text
order    = log10(max(abs(supportScore), 1))
sign     = supportScore > 0 ? 1 : supportScore < 0 ? -1 : 0
seconds  = floor(Date.parse(publishedAt) / 1000) - 1134028003
hotScore = Number((sign * order + seconds / 45000).toFixed(7))
```

These are ECMAScript `number` operations (IEEE 754 binary64); `toFixed(7)` and
the following `Number(...)` conversion are part of the formula.

Sorting is deterministic:

- Define `compareCodeUnits(left, right)` as
  `left < right ? -1 : left > right ? 1 : 0`. ECMAScript string relational
  comparison is lexicographic over UTF-16 code units and does not use a host
  locale.
- New: `compareCodeUnits(right.publishedAt, left.publishedAt)`, then
  `compareCodeUnits(left.id, right.id)`.
- Hot: `right.hotScore - left.hotScore`, then
  `compareCodeUnits(right.publishedAt, left.publishedAt)`, then
  `compareCodeUnits(left.id, right.id)`.

This feed-ordering rule is separate from the versioned canonical artifact
encoder described above; rebuilding does not change existing artifact bytes or
digests.

Each output entry has exactly the canonical rebuild projection:

```ts
interface PublicPostDto {
  id: string;
  reportId: string;
  organizationId: string;
  publicPackage: PublicReportPackage;
  publishedAt: string;
  confirmationKind: "chain";
  upvotes: number;
  downvotes: number;
  netVotes: number;
  supportScore: number;
  hotScore: number;
  tipsOpen: boolean;
  publicationStatus: "anchored";
  releasedArtifactCid: string;
  anchor: {
    transactionHash: string;
    replication: "replicated";
    verification: "anchored";
  };
}
```

`releasedArtifactCid` is the raw CIDv1 derived from the verified report-event
digest. The reference rebuild labels replication `replicated` because that
invocation retrieved and verified the exact artifact bytes from its configured
IPFS gateway. `anchor.transactionHash` is the preserved report-event transaction
hash; no repository transaction metadata is consulted.

Do not perform an organization-name or minimum-tip lookup. Those values are not
part of the event-and-artifact rebuild boundary.

## Fail-closed checklist

The verifier returns no partial feed and writes no output when any invariant
fails, including malformed RPC pagination or event shapes, a wrong emitter,
duplicate `report_id_hash`, malformed numeric encoding, missing IPFS bytes, raw
digest mismatch, noncanonical JSON bytes, invalid artifact shape, substituted
report or author identity, duplicate post identity, batch gap or rewrite,
pointer mismatch, invalid operator attestation, unknown vote or tip post,
duplicate snapshot state, missing or mutated vote `chainId`, invalid wallet
signature, or malformed wallet RPC verdict.
