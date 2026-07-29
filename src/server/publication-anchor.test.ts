import assert from "node:assert/strict";
import { test } from "node:test";
import type { PublicationAnchorVerificationInput } from "./ports";
import { StarknetPublicationAnchorVerifier } from "./publication-anchor";

const INPUT: PublicationAnchorVerificationInput = {
  transactionHash: "0xabc",
  helperAddress: "0x444",
  reportIdHash: "0x166ad18f48e77044b8f87c0753c69b75f06f85fc6308f1ad98218ee0b25a3a4",
  artifactSha256: `0x${"11".repeat(16)}${"22".repeat(16)}`,
  authorPublicKeyHash: "0x37b5dd0807c20736b239cee5eee70f0d2e4030bb2f052a300df31a259063f4a",
};

const SELECTOR = "0x1475bbca4648670d178ca8e161ea88103779fd69eb2186d2b8f4fd8712f1532";

function event(overrides: Record<string, unknown> = {}) {
  return {
    from_address: "0x0444",
    keys: [SELECTOR, "0x0", INPUT.reportIdHash],
    data: [`0x${"11".repeat(16)}`, `0x${"22".repeat(16)}`, INPUT.authorPublicKeyHash],
    ...overrides,
  };
}

function acceptedReceipt(events: unknown[] = [event()], overrides: Record<string, unknown> = {}) {
  return {
    transaction_hash: "0x0abc",
    finality_status: "ACCEPTED_ON_L2",
    execution_status: "SUCCEEDED",
    events,
    ...overrides,
  };
}

async function verify(receipt: unknown, input = INPUT) {
  return new StarknetPublicationAnchorVerifier({
    getTransactionReceipt: async () => receipt,
  }).verifyReportPublished(input);
}

test("an accepted publication requires exactly one normalized matching ReportPublished event", async () => {
  assert.deepEqual(await verify(acceptedReceipt()), { status: "accepted", reportSequence: 0 });
  assert.deepEqual(await verify({ value: acceptedReceipt() }), { status: "accepted", reportSequence: 0 });

  const mismatches = [
    acceptedReceipt([event({ from_address: "0x445" })]),
    acceptedReceipt([event({ keys: ["0x999", "0x0", INPUT.reportIdHash] })]),
    acceptedReceipt([event({ keys: [SELECTOR, "0x0", "0x999"] })]),
    acceptedReceipt([event({ keys: [SELECTOR, "0x20000000000000", INPUT.reportIdHash] })]),
    acceptedReceipt([event({ data: ["0x999", `0x${"22".repeat(16)}`, INPUT.authorPublicKeyHash] })]),
    acceptedReceipt([event({ data: [`0x${"11".repeat(16)}`, `0x${"22".repeat(16)}`, "0x999"] })]),
    acceptedReceipt([]),
    acceptedReceipt([event(), event()]),
  ];

  for (const receipt of mismatches) {
    const result = await verify(receipt);
    assert.equal(result.status, "failed");
    assert.equal(result.reason, "REPORT_PUBLISHED_EVENT_MISMATCH");
  }
});

test("a bare or mismatched transaction hash is not publication proof", async () => {
  assert.equal((await verify(acceptedReceipt([]))).status, "failed");
  const mismatched = await verify(acceptedReceipt([event()], { transaction_hash: "0xdef" }));
  assert.deepEqual(mismatched, {
    status: "failed",
    reason: "RECEIPT_TRANSACTION_MISMATCH",
  });
  const camelCaseMismatch = await verify(acceptedReceipt([event()], {
    transaction_hash: undefined,
    transactionHash: "0xdef",
  }));
  assert.equal(camelCaseMismatch.status, "failed");
  assert.equal(camelCaseMismatch.reason, "RECEIPT_TRANSACTION_MISMATCH");
});

test("receipt proof requires exactly one valid matching transaction hash alias", async () => {
  const camelOnly = await verify(acceptedReceipt([event()], {
    transaction_hash: undefined,
    transactionHash: "0x0abc",
  }));
  assert.deepEqual(camelOnly, { status: "accepted", reportSequence: 0 });

  for (const receipt of [
    acceptedReceipt([event()], { transaction_hash: undefined }),
    acceptedReceipt([event()], { transactionHash: "0x0abc" }),
    acceptedReceipt([event()], { transactionHash: "0xdef" }),
    acceptedReceipt([event()], { transaction_hash: "not-a-felt" }),
    acceptedReceipt([event()], { transaction_hash: undefined, transactionHash: "not-a-felt" }),
  ]) {
    assert.deepEqual(await verify(receipt), {
      status: "failed",
      reason: "RECEIPT_TRANSACTION_MISMATCH",
    });
  }

  for (const transactionHash of ["not-a-felt", "0x0", `0x${"f".repeat(64)}`]) {
    assert.deepEqual(await verify(acceptedReceipt(), { ...INPUT, transactionHash }), {
      status: "failed",
      reason: "RECEIPT_TRANSACTION_MISMATCH",
    });
  }
});

test("pending, reverted, and rejected receipt outcomes are classified without throwing", async () => {
  const pending = await verify({ transaction_hash: "0xabc", finality_status: "RECEIVED", events: [] });
  assert.equal(pending.status, "pending");

  for (const receipt of [
    acceptedReceipt([], { execution_status: "REVERTED", revert_reason: "bad invoke" }),
    { transaction_hash: "0xabc", finality_status: "REJECTED", execution_status: "REJECTED", events: [] },
  ]) {
    const result = await verify(receipt);
    assert.equal(result.status, "failed");
    assert.match(result.reason ?? "", /^TRANSACTION_(?:REVERTED|REJECTED)$/);
  }

  const unavailable = new StarknetPublicationAnchorVerifier({
    getTransactionReceipt: async () => {
      throw new Error("Transaction hash not found");
    },
  });
  assert.equal((await unavailable.verifyReportPublished(INPUT)).status, "pending");
});

test("malformed accepted receipt event fields fail closed", async () => {
  for (const malformed of [
    event({ keys: [SELECTOR] }),
    event({ data: [`0x${"11".repeat(16)}`, `0x${"22".repeat(16)}`] }),
    event({ from_address: "not-a-felt" }),
    null,
  ]) {
    assert.equal((await verify(acceptedReceipt([malformed]))).status, "failed");
  }
});
