# Task 12 report — verified feed rebuild from chain and IPFS

## Outcome

Implemented a standalone `rebuild-feed` path that reconstructs the canonical
public feed using only paginated Starknet helper events, the helper's operator
attestation public key, and exact IPFS artifact bytes. The domain rebuild is
network/filesystem independent and fails closed before emitting a partial feed.

No live RPC, IPFS gateway, or deployment was exercised.

## TDD evidence

- Initial RED: the first report fixture failed because `rebuildVerifiedFeed`
  did not exist, then failed with the explicit not-implemented boundary.
- Report RED: 1/7 passed before exact digest/canonical-byte checks, event
  bindings, author verification, duplicate publication rejection, and unique
  post identity were implemented.
- Batch/vote RED: 8/15 passed before sequence/pointer/attestation validation,
  all-snapshot wallet verification, latest-snapshot projection, and explicit
  vote/tip invariants were implemented.
- CLI RED: 16/19 passed before the required argument parser, exact paginated
  event decoder, helper view, and IPFS transport existed.
- Review RED: focused tests caught accepted noncanonical batch/RPC felts and
  extra wallet RPC return values before the fail-closed transport fixes.
- Final focused GREEN: 21/21 passed.

## Delivered behavior

- `rebuildVerifiedFeed` deterministically normalizes and verifies the complete
  `ReportPublished` set, rejecting duplicate normalized publication keys before
  any artifact fetch, including collision-shaped events for distinct raw IDs.
- Report and batch artifacts are addressed by the event's complete SHA-256,
  decoded as strict UTF-8, parsed with exact runtime schemas, and required to
  equal their canonical re-encoding byte-for-byte.
- Report events bind helper, raw report ID hash, author public-key hash,
  chain-only confirmation, author release signature, and globally unique post
  identity.
- Batch events require canonical felt encodings, a contiguous sequence from
  zero, exact full-signed-artifact digests, matching event and artifact previous
  pointers, and a valid complete operator-attested chain.
- Every vote in every accepted snapshot is verified with its persisted
  `chainId` and exact Canary typed data. Unknown posts, malformed/duplicate
  normalized wallet states, invalid signatures, and unknown/duplicate tip rows
  fail closed.
- Only the latest fully verified snapshot supplies vote counts, tip boost, and
  `tipsOpen`. Missing/newer reports default to zero/open. `hot` and `new`
  projections deep-equal `CanaryService.listFeed` at the same accepted anchor
  and finalized-batch boundary, excluding newer repository-only signals.
- `scripts/rebuild-feed.ts` requires `--rpc-url` and `--helper-address`, defaults
  to `https://ipfs.io` and `feed.json`, paginates both exact helper selectors
  from block zero to latest, rejects malformed pages/events and token cycles,
  and bounds pagination.
- The CLI validates IPFS status/body bytes and accepts wallet
  `is_valid_signature` only for an exact one-felt `VALID`/`1` result. Output is
  written only after the entire rebuild succeeds.

## Verification

- `node --import tsx --test src/domain/rebuild.test.ts`: 21/21 passed.
- `yarn typecheck`: passed.
- `yarn test`: 184/184 passed.
- `yarn build`: passed; Next.js compiled, typechecked, and generated all 13
  static pages/routes.
- `git diff --check`: passed.

## Review

- Standards axis: no hard violations; four nonblocking refactor judgments about
  shared felt/wallet verification primitives, CLI breadth, and primitive event
  fields. Those cross-module refactors were not expanded into this task.
- Spec axis: three findings were fixed before final verification: canonical
  batch/RPC numeric inputs, a distinct-raw-ID duplicate publication fixture,
  and exact one-felt wallet RPC return validation. No scope creep was found.

## Concerns

- Operational success still depends on a complete archival event history from
  the selected Starknet RPC and availability of every referenced CID at the
  selected IPFS gateway. Those external gates are intentionally explicit and
  were not inferred from local tests.
