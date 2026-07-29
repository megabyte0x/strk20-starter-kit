import assert from "node:assert/strict";
import { test } from "node:test";
import { hash, num } from "starknet";
import { sha256Hex } from "@/domain/canonical";
import { cidV1FromSha256Hex, feltPairFromSha256Hex } from "@/domain/cid";
import type { SignedSignalBatchArtifact } from "@/domain/types";
import type {
  StagedSignalBatchRecord,
  SubmittedSignalBatchRecord,
} from "./signal-batches";
import * as operatorModule from "../../scripts/anchor-signal-batch";

interface RecoverySource {
  getEvents(filter: unknown): Promise<unknown>;
  getTransactionReceipt(transactionHash: string): Promise<unknown>;
}

const operator = operatorModule as unknown as {
  findRecoveryReceipt(
    source: RecoverySource,
    stage: StagedSignalBatchRecord,
    options?: { maxPages?: number },
  ): Promise<{ receipt: unknown; transactionHash: string }>;
  reconcileSubmittedTransaction(
    source: Pick<RecoverySource, "getTransactionReceipt">,
    stage: StagedSignalBatchRecord,
    submitted: SubmittedSignalBatchRecord,
  ): Promise<
    | { status: "accepted"; receipt: unknown; transactionHash: string }
    | { status: "retryable"; reason: string }
  >;
};

function staged(): StagedSignalBatchRecord {
  const artifact: SignedSignalBatchArtifact = {
    version: "canary-signed-signal-batch-v1",
    batch: {
      sequence: 0,
      reportCount: 0,
      previousBatchSha256: null,
      generatedAt: "2026-07-29T10:00:00.000Z",
      votes: [],
      tipAggregates: [],
    },
    attestation: { r: "0x1", s: "0x2" },
  };
  const artifactSha256 = sha256Hex(artifact);
  return {
    version: "canary-staged-signal-batch-v1",
    helperAddress: "0xabc",
    operatorAttestationPublicKey: "0x777",
    artifact,
    artifactSha256,
    artifactCid: cidV1FromSha256Hex(artifactSha256),
  };
}

function submitted(stage: StagedSignalBatchRecord): SubmittedSignalBatchRecord {
  return {
    version: "canary-submitted-signal-batch-v1",
    helperAddress: stage.helperAddress,
    sequence: stage.artifact.batch.sequence,
    artifactSha256: stage.artifactSha256,
    transactionHash: "0xdd",
  };
}

function acceptedReceipt(stage: StagedSignalBatchRecord): Record<string, unknown> {
  const selector = num.toHex(hash.getSelectorFromName("BatchAnchored"));
  const [high, low] = feltPairFromSha256Hex(stage.artifactSha256);
  return {
    transaction_hash: "0xdd",
    finality_status: "ACCEPTED_ON_L2",
    execution_status: "SUCCEEDED",
    events: [{
      from_address: stage.helperAddress,
      keys: [selector, "0x0"],
      data: ["0x0", high, low, "0x0", "0x0"],
    }],
  };
}

test("normalizes only canonical safe u64 helper report counts", () => {
  assert.equal(operatorModule.normalizeHelperReportCount("0x0"), 0);
  assert.equal(
    operatorModule.normalizeHelperReportCount("0x1fffffffffffff"),
    Number.MAX_SAFE_INTEGER,
  );
  for (const malformed of [undefined, 0, "0X0", "0x00", "0x01", "0xA", "1"]) {
    assert.throws(
      () => operatorModule.normalizeHelperReportCount(malformed),
      /malformed get_published_report_count helper response/i,
    );
  }
  for (const overflow of ["0x20000000000000", "0x10000000000000000"]) {
    assert.throws(
      () => operatorModule.normalizeHelperReportCount(overflow),
      /exceeds the supported safe integer range/i,
    );
  }
});

test("a submitted journal reconciles only its exact transaction and fails closed while pending", async () => {
  const stage = staged();
  const journal = submitted(stage);
  const requested: string[] = [];
  await assert.rejects(
    operator.reconcileSubmittedTransaction(
      {
        async getTransactionReceipt(transactionHash) {
          requested.push(transactionHash);
          return {
            transaction_hash: transactionHash,
            finality_status: "RECEIVED",
            execution_status: "SUCCEEDED",
            events: [],
          };
        },
      },
      stage,
      journal,
    ),
    /pending or ambiguous/i,
  );
  assert.deepEqual(requested, ["0xdd"]);

  assert.deepEqual(
    await operator.reconcileSubmittedTransaction(
      { async getTransactionReceipt() { return acceptedReceipt(stage); } },
      stage,
      journal,
    ),
    {
      status: "accepted",
      receipt: acceptedReceipt(stage),
      transactionHash: "0xdd",
    },
  );
});

test("only a definitive reverted receipt permits deliberate retry", async () => {
  const stage = staged();
  const journal = submitted(stage);
  const receipt = {
    transaction_hash: "0xdd",
    finality_status: "ACCEPTED_ON_L2",
    execution_status: "REVERTED",
    events: [],
  };
  const resolution = await operator.reconcileSubmittedTransaction(
    { async getTransactionReceipt() { return receipt; } },
    stage,
    journal,
  );
  assert.equal(resolution.status, "retryable");
});

test("malformed submitted receipt statuses and hashes remain ambiguous", async () => {
  const stage = staged();
  const journal = submitted(stage);
  for (const receipt of [
    {
      transaction_hash: "0xdd",
      finality_status: "REJECTED",
      events: [],
    },
    {
      transaction_hash: "0xdd",
      finality_status: "RECEIVED",
      execution_status: "REJECTED",
      events: [],
    },
    {
      transaction_hash: "0xee",
      finality_status: "REJECTED",
      events: [],
    },
    {
      finality_status: "REJECTED",
      events: [],
    },
    {
      transaction_hash: "0xdd",
      events: [],
    },
    {
      transaction_hash: "0xdd",
      finality_status: "ACCEPTED_ON_L2",
      execution_status: "REJECTED",
      events: [],
    },
    {
      transaction_hash: "0xdd",
      finality_status: "accepted_on_l2",
      execution_status: "REVERTED",
      events: [],
    },
    {
      transaction_hash: "0xdd",
      finality_status: "ACCEPTED_ON_L2",
      execution_status: "reverted",
      events: [],
    },
  ]) {
    await assert.rejects(
      operator.reconcileSubmittedTransaction(
        { async getTransactionReceipt() { return receipt; } },
        stage,
        journal,
      ),
      /pending or ambiguous/i,
    );
  }
});

test("accepted-event recovery rejects malformed, cyclic, and unbounded pagination", async () => {
  const stage = staged();
  const source = (tokens: Array<string | undefined>): RecoverySource => {
    let calls = 0;
    return {
      async getEvents() {
        const continuation_token = tokens[calls++];
        return {
          events: [],
          ...(continuation_token === undefined ? {} : { continuation_token }),
        };
      },
      async getTransactionReceipt() {
        throw new Error("receipt lookup must not run");
      },
    };
  };

  await assert.rejects(
    operator.findRecoveryReceipt(source([""]), stage),
    /MALFORMED_RECOVERY_CONTINUATION_TOKEN/,
  );
  await assert.rejects(
    operator.findRecoveryReceipt(source(["cycle", "cycle"]), stage),
    /RECOVERY_CONTINUATION_TOKEN_CYCLE/,
  );
  await assert.rejects(
    operator.findRecoveryReceipt(source(["one", "two", "three"]), stage, { maxPages: 2 }),
    /RECOVERY_EVENT_PAGE_LIMIT_EXCEEDED/,
  );
});
