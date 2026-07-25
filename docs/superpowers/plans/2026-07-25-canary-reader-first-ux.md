# Canary reader-first UX implementation plan

**Source:** `../../../../docs/superpowers/specs/2026-07-25-canary-reader-first-ux-design.md`
**Status:** Implementation complete — browser interaction verification deferred at user request.
**Scope:** Route-based reader surface while preserving the existing encrypted-report, STRK20, authorship, and payout boundaries.

## Guardrails

- Public routes never render the confidential form, organization ciphertext tools, nine-state rail, receipt data, or a private reward destination.
- No new browser persistence: draft plaintext, evidence, receipt passwords, author secrets, and claim destinations remain in memory and are cleared by reload.
- Public DTOs and URLs continue to exclude exact tips, pooled totals, voter identifiers, transaction hashes, secrets, notes, proofs, and private keys.
- Keep the current privacy language: STRK20 private transfers do not make timing, endpoints, deposits, withdrawals, Canary, or the organization invisible.

## Pre-agreed verification seams

1. **Reader API:** `GET /api/feed?sort=hot|new` and `GET /api/posts/:postId` provide deterministic, redacted public posts; invalid API sorts fail validation.
2. **Reader routes:** `/`, `/?sort=hot|new`, and `/post/:postId` match the visible public reader surface, including safe missing-post handling.
3. **Submission lifecycle:** `/submit` keeps recipient → report → confirm → receipt/release ordering, a protected-receipt gate, irreversible publication confirmation, and deliberate-discard warning without browser persistence.
4. **Utility boundaries:** `/claim?post=:postId` and `/desk` retain the fresh-challenge and one-final-payout safeguards outside the reader shell.
5. **Accessibility and privacy:** keyboard-reachable voting/sort/stepper controls, live feedback, responsive layout, and sensitive-field redaction remain verified.

## Work

- [x] Add feed-sort parsing and deterministic `hot`/`new` service ordering; expose a direct redacted public-post lookup and cover both through server tests.
- [x] Add the feed query and direct-post API routes, including standard validation and safe 404 envelopes; update the client API mapping without widening `PublicPost`.
- [x] Replace the single public flow rail with route-aware header navigation and reader pages. The feed gets card vote rails, URL-backed sort controls, a restrained sidebar, and direct disclosure links.
- [x] Move disclosure reading, evidence downloads, private tip state, and authorship-claim entry into `/post/:postId`; never put a tip or claim action on a feed card.
- [x] Convert `/submit` to an in-memory four-step flow and add an explicit unfinished-draft warning. Keep encryption, commitment, receipt, and release operations unchanged.
- [x] Move claim and desk entry points to their dedicated routes, retaining local receipt unlock, fresh ten-minute challenges, deliberate reward-address binding, and one-transfer payout gates.
- [x] Add source/route contracts where the existing lightweight test stack cannot execute React interactions; run targeted tests, typecheck, the full suite, and production build.
- [ ] Run rendered desktop/keyboard browser interaction checks when requested; mobile interaction checks are out of scope for this pass.
- [x] Commit the scoped app changes on `codex/canary-reader-first-ux`.

## Manual acceptance checklist

- [ ] `/` opens Hot, excludes confidential/organization tools, and a keyboard user can switch to New; both sort choices have shareable URLs.
- [ ] A card vote emits clear feedback without reordering the current list; its disclosure link opens the correct public detail.
- [ ] A direct disclosure URL displays only released material and a missing ID discloses no private data.
- [ ] `/submit` progresses through all four stages, blocks release until protected-receipt acknowledgement, and loses a draft on reload.
- [ ] `/claim` and `/desk` expose no reader-facing ciphertext or organization actions; wallet approvals remain deliberate.
- [ ] Desktop and 390px mobile layouts have no body overflow; tab focus and reduced-motion behavior remain usable.
