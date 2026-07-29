import assert from "node:assert/strict";
import test from "node:test";
import { constants as snConstants, ec, hash, num } from "starknet";
import { CANARY_COMMITMENT_DOMAIN } from "@/contracts/canaryCommitment";
import { buildPublishAnchorInvoke } from "@/contracts/canaryPublication";
import {
  buildCommitmentActions,
  buildPublicationActions,
  buildTransferActions,
  signVote,
  submitReportPublication,
  supportsWalletApi,
  waitForCommitmentRecorded,
  walletGate,
} from "./strk20";

// SNIP wallet-API FELT: minimal hex, no zero-padding. Wallets validate every
// payload field against this and reject violations with INVALID_REQUEST_PAYLOAD.
const WALLET_FELT_PATTERN = /^0x(0|[a-fA-F1-9][a-fA-F0-9]{0,62})$/;
const PLACEHOLDER_PATTERN = /^\$\{(?:openNoteIds\[[0-9]+\]|poolAddress)\}$/;

test("Wallet API capability detection requires 0.10+ without reading balances", () => {
  assert.equal(supportsWalletApi([]), false);
  assert.equal(supportsWalletApi(["0.9"]), false);
  assert.equal(supportsWalletApi(["wallet-api:0.10"]), true);
  assert.equal(supportsWalletApi(["1.0.0"]), true);
});

test("wallet gate distinguishes disconnected, unsupported, wrong-network, and ready", () => {
  assert.equal(walletGate({ specs: [], chain: "" }).ready, false);
  const account = {} as never;
  const unsupported = walletGate({ account, specs: ["0.9"], chain: snConstants.StarknetChainId.SN_SEPOLIA });
  assert.equal(unsupported.ready, false);
  if (!unsupported.ready) assert.equal(unsupported.code, "unsupported_wallet");
  const wrongNetwork = walletGate({ account, specs: ["0.10"], chain: "0x123" });
  assert.equal(wrongNetwork.ready, false);
  if (!wrongNetwork.ready) assert.equal(wrongNetwork.code, "wrong_network");
  assert.deepEqual(walletGate({ account, specs: ["0.10"], chain: snConstants.StarknetChainId.SN_SEPOLIA }), {
    ready: true,
    providerIndex: 2,
    network: "SEPOLIA",
  });
});

test("report commitment actions preserve wallet-substituted literal placeholders", () => {
  const actions = buildCommitmentActions({
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    organizationId: "org-1",
    reportId: "report-1",
    encryptedDigest: "0x5",
    reportHash: "0x6",
    authorPublicKey: "0x7",
  });
  assert.equal(actions[1].type, "transfer");
  if (actions[1].type === "transfer") assert.equal(actions[1].amount, "OPEN");
  assert.equal(actions[2].type, "invoke");
  if (actions[2].type === "invoke") {
    assert.deepEqual(actions[2].calldata.slice(-2), ["${poolAddress}", "${openNoteIds[0]}"]);
    assert.equal(actions[2].calldata.length, 10);
    assert.equal(actions[2].calldata[4], "0x6", "canonical Stark hash remains raw");
    assert.notEqual(actions[2].calldata[3], "0x5", "SHA-256 encrypted digest is deterministically felt-encoded");
    assert.equal(actions[2].calldata[6], "0x1", "the helper receives the exact withdrawn token");
    assert.equal(actions[2].calldata[7], "0x2", "the helper receives the exact withdrawn amount");
    assert.equal(actions[2].calldata[0], num.toHex(hash.starknetKeccak(CANARY_COMMITMENT_DOMAIN)));
    for (const felt of actions[2].calldata.slice(0, -2)) {
      assert.ok(num.toBigInt(felt) < ec.starkCurve.CURVE.n, `${felt} must fit the Stark curve field`);
    }
  }
});

test("publication actions wrap the exact complete-artifact anchor descriptor", () => {
  const input = {
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    reportId: "report-1",
    releasedArtifactSha256: `0x${"11".repeat(32)}`,
    authorPublicKey: "0x7",
  };
  const actions = buildPublicationActions(input);
  assert.equal(actions.length, 3);
  assert.deepEqual(actions[0], { type: "withdraw", token: "0x1", amount: "0x2", recipient: "0x4" });
  assert.deepEqual(actions[1], { type: "transfer", token: "0x1", amount: "OPEN", recipient: "0x3" });
  assert.deepEqual(actions[2], {
    type: "invoke",
    contract: "0x4",
    calldata: buildPublishAnchorInvoke({
      reportId: input.reportId,
      releasedArtifactSha256: input.releasedArtifactSha256,
      authorPublicKey: input.authorPublicKey,
      token: input.token,
      amount: input.amount,
    }),
  });
});

test("publication wallet helper submits one descriptor and returns only after acceptance", async () => {
  let walletCalls = 0;
  let waitCalls = 0;
  const account = {
    strk20InvokeTransaction: async (actions: unknown) => {
      walletCalls += 1;
      assert.deepEqual(actions, buildPublicationActions({
        token: "0x1",
        amount: "0x2",
        recipient: "0x3",
        helper: "0x4",
        reportId: "report-1",
        releasedArtifactSha256: `0x${"11".repeat(32)}`,
        authorPublicKey: "0x7",
      }));
      return { transaction_hash: "0xabc" };
    },
  } as never;
  const transactionHash = await submitReportPublication({
    account,
    specs: ["0.10"],
    chain: snConstants.StarknetChainId.SN_SEPOLIA,
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    reportId: "report-1",
    releasedArtifactSha256: `0x${"11".repeat(32)}`,
    authorPublicKey: "0x7",
  }, {
    waitForTransaction: async (hash: string) => {
      waitCalls += 1;
      assert.equal(hash, "0xabc");
      return { execution_status: "SUCCEEDED" };
    },
  });
  assert.equal(transactionHash, "0xabc");
  assert.equal(walletCalls, 1);
  assert.equal(waitCalls, 1);
});

test("publication wallet helper durably records the submitted hash before waiting for acceptance", async () => {
  let releasePersistence!: () => void;
  const persistenceGate = new Promise<void>((resolve) => {
    releasePersistence = resolve;
  });
  let persistenceStarted!: () => void;
  const started = new Promise<void>((resolve) => {
    persistenceStarted = resolve;
  });
  let waitCalls = 0;
  const pending = submitReportPublication({
    account: {
      strk20InvokeTransaction: async () => ({ transaction_hash: "0xabc" }),
    } as never,
    specs: ["0.10"],
    chain: snConstants.StarknetChainId.SN_SEPOLIA,
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    reportId: "report-1",
    releasedArtifactSha256: `0x${"11".repeat(32)}`,
    authorPublicKey: "0x7",
    onSubmitted: async (transactionHash) => {
      assert.equal(transactionHash, "0xabc");
      persistenceStarted();
      await persistenceGate;
    },
  }, {
    waitForTransaction: async () => {
      waitCalls += 1;
      return { execution_status: "SUCCEEDED" };
    },
  });

  await started;
  assert.equal(waitCalls, 0);
  releasePersistence();
  assert.equal(await pending, "0xabc");
  assert.equal(waitCalls, 1);
});

test("publication wallet helper classifies a no-hash transport failure as ambiguous", async () => {
  await assert.rejects(
    submitReportPublication({
      account: {
        strk20InvokeTransaction: async () => {
          throw new Error("wallet response channel closed");
        },
      } as never,
      specs: ["0.10"],
      chain: snConstants.StarknetChainId.SN_SEPOLIA,
      token: "0x1",
      amount: "0x2",
      recipient: "0x3",
      helper: "0x4",
      reportId: "report-1",
      releasedArtifactSha256: `0x${"11".repeat(32)}`,
      authorPublicKey: "0x7",
    },
    {
      waitForTransaction: async () => {
        throw new Error("must not wait without a transaction hash");
      },
    },
    {
      eventSource: {
        getBlockNumber: async () => 1,
        getEvents: async () => ({ events: [] }),
      },
      intervalMs: 1,
      timeoutMs: 20,
    }),
    (error: unknown) =>
      error !== null &&
      typeof error === "object" &&
      "code" in error &&
      error.code === "submission_unknown" &&
      !("transactionHash" in error && error.transactionHash),
  );
});

test("a wallet payload rejection retries instantly without watching the chain", async () => {
  let recoveryPolls = 0;
  let recoveryAnnounced = false;
  await assert.rejects(
    submitReportPublication({
      account: {
        strk20InvokeTransaction: async () => {
          throw new Error("INVALID_REQUEST_PAYLOAD: token felt is zero padded");
        },
      } as never,
      specs: ["0.10"],
      chain: snConstants.StarknetChainId.SN_SEPOLIA,
      token: "0x1",
      amount: "0x2",
      recipient: "0x3",
      helper: "0x4",
      reportId: "report-1",
      releasedArtifactSha256: `0x${"11".repeat(32)}`,
      authorPublicKey: "0x7",
      onChainRecovery: () => {
        recoveryAnnounced = true;
      },
    }, {
      waitForTransaction: async () => {
        throw new Error("must not wait without a transaction hash");
      },
    }, {
      eventSource: {
        getBlockNumber: async () => 1,
        getEvents: async () => {
          recoveryPolls += 1;
          return { events: [] };
        },
      },
      intervalMs: 1,
      timeoutMs: 5_000,
    }),
    (error: unknown) =>
      error !== null &&
      typeof error === "object" &&
      "code" in error &&
      error.code === "known_not_submitted",
  );
  assert.equal(recoveryAnnounced, false, "no chain watch is announced for a pre-submission rejection");
  const pollsAtRejection = recoveryPolls;
  await new Promise((resolve) => setTimeout(resolve, 25));
  assert.ok(
    recoveryPolls <= pollsAtRejection + 1,
    "the chain watch stops once the pre-submission rejection settles",
  );
});

test("an ambiguous wallet failure announces the chain watch before resolving", async () => {
  const order: string[] = [];
  const transactionHash = await submitReportPublication({
    account: {
      strk20InvokeTransaction: async () => {
        throw new Error("wallet response channel closed");
      },
    } as never,
    specs: ["0.10"],
    chain: snConstants.StarknetChainId.SN_SEPOLIA,
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    reportId: "report-1",
    releasedArtifactSha256: `0x${"11".repeat(32)}`,
    authorPublicKey: "0x7",
    onChainRecovery: () => {
      order.push("announced");
    },
  }, {
    waitForTransaction: async () => ({ execution_status: "SUCCEEDED" }),
  }, {
    eventSource: {
      getBlockNumber: async () => 1,
      getEvents: async () => {
        order.push("polled");
        return { events: [{ transaction_hash: "0xabc" }] };
      },
    },
    intervalMs: 1,
    timeoutMs: 5_000,
  });
  assert.equal(transactionHash, "0xabc");
  assert.ok(order.includes("announced"), "the ambiguous failure announces the chain watch");
});

test("publication wallet helper recovers a landed transaction from the ReportPublished event", async () => {
  const seenFilters: any[] = [];
  const submittedHashes: string[] = [];
  let waitCalls = 0;
  const transactionHash = await submitReportPublication({
    account: {
      strk20InvokeTransaction: async () => {
        throw new Error("wallet response channel closed");
      },
    } as never,
    specs: ["0.10"],
    chain: snConstants.StarknetChainId.SN_SEPOLIA,
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    reportId: "report-1",
    releasedArtifactSha256: `0x${"11".repeat(32)}`,
    authorPublicKey: "0x7",
    onSubmitted: (hash) => {
      submittedHashes.push(hash);
    },
  }, {
    waitForTransaction: async (hash: string) => {
      waitCalls += 1;
      assert.equal(hash, "0xabc");
      return { execution_status: "SUCCEEDED" };
    },
  }, {
    eventSource: {
      getBlockNumber: async () => 100,
      getEvents: async (filter) => {
        seenFilters.push(filter);
        return { events: [{ transaction_hash: "0xabc" }] };
      },
    },
    intervalMs: 1,
    timeoutMs: 5_000,
  });
  assert.equal(transactionHash, "0xabc");
  assert.deepEqual(submittedHashes, ["0xabc"]);
  assert.equal(waitCalls, 1);
  assert.equal(seenFilters[0].keys.length, 3, "selector, any sequence, then report id hash");
  assert.equal(seenFilters[0].keys[0][0], num.toHex(hash.starknetKeccak("ReportPublished")));
  assert.deepEqual(seenFilters[0].keys[1], []);
  assert.equal(seenFilters[0].keys[2][0], num.toHex(hash.starknetKeccak("report-1")));
});

test("publication wallet helper accepts the ReportPublished event while the wallet promise hangs", async () => {
  const transactionHash = await submitReportPublication({
    account: {
      strk20InvokeTransaction: () => new Promise(() => {}),
    } as never,
    specs: ["0.10"],
    chain: snConstants.StarknetChainId.SN_SEPOLIA,
    token: "0x1",
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    reportId: "report-1",
    releasedArtifactSha256: `0x${"11".repeat(32)}`,
    authorPublicKey: "0x7",
  }, {
    waitForTransaction: async () => ({ execution_status: "SUCCEEDED" }),
  }, {
    eventSource: {
      getBlockNumber: async () => 100,
      getEvents: async () => ({ events: [{ transaction_hash: "0xdef" }] }),
    },
    intervalMs: 1,
    timeoutMs: 5_000,
  });
  assert.equal(transactionHash, "0xdef");
});

test("report commitment actions reject a zero or malformed token address", () => {
  const base = {
    amount: "0x2",
    recipient: "0x3",
    helper: "0x4",
    organizationId: "org-1",
    reportId: "report-1",
    encryptedDigest: "0x5",
    reportHash: "0x6",
    authorPublicKey: "0x7",
  };
  assert.throws(() => buildCommitmentActions({ ...base, token: "0x0" }), /token/i);
  assert.throws(() => buildCommitmentActions({ ...base, token: "0x000000" }), /token/i);
  assert.throws(() => buildCommitmentActions({ ...base, token: "not-hex" }), /token/i);
  assert.doesNotThrow(() => buildCommitmentActions({ ...base }));
});

test("commitment actions emit wallet-API felts even from zero-padded config values", () => {
  const actions = buildCommitmentActions({
    token: "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
    amount: "0x1",
    recipient: "0x05d20a54dd2A70B9cCBB3aD88535737FeEE39Cc5B9f2009072617EC37bC4dc83",
    helper: "0x01d5fc9d9f8fe71112f74d5472eb4d5e602d0ab82bdfb7901f4b60b925e72571",
    organizationId: "org-1",
    reportId: "report-1",
    encryptedDigest: "0x5",
    reportHash: "0x06ab",
    authorPublicKey: "0x7",
  });
  for (const action of actions) {
    for (const [field, value] of Object.entries(action)) {
      if (field === "type" || value === "OPEN") continue;
      if (Array.isArray(value)) {
        for (const item of value) {
          assert.ok(
            WALLET_FELT_PATTERN.test(item) || PLACEHOLDER_PATTERN.test(item),
            `calldata item ${item} must be a wallet-API felt or placeholder`,
          );
        }
        continue;
      }
      assert.ok(WALLET_FELT_PATTERN.test(value as string), `${field} ${value} must be a wallet-API felt`);
    }
  }
});

test("transfer actions emit wallet-API felts even from zero-padded config values", () => {
  const actions = buildTransferActions({
    token: "0x04718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d",
    amount: "0x0de0b6b3a7640000",
    recipient: "0x075a180e18e56da1b1cae181c92a288f586f5fe22c18df21cf97886f1e4b316c",
  });
  assert.equal(actions.length, 1);
  const [transfer] = actions;
  assert.equal(transfer.type, "transfer");
  if (transfer.type === "transfer") {
    assert.ok(WALLET_FELT_PATTERN.test(transfer.token), `token ${transfer.token}`);
    assert.ok(WALLET_FELT_PATTERN.test(transfer.recipient), `recipient ${transfer.recipient}`);
    assert.ok(WALLET_FELT_PATTERN.test(transfer.amount), `amount ${transfer.amount}`);
  }
});

test("commitment event watcher recovers the transaction hash without a wallet callback", async () => {
  const seenFilters: any[] = [];
  let calls = 0;
  const provider = {
    getBlockNumber: async () => 12430000,
    getEvents: async (filter: any) => {
      seenFilters.push(filter);
      calls += 1;
      return calls < 2 ? { events: [] } : { events: [{ transaction_hash: "0xabc" }] };
    },
  };
  const found = await waitForCommitmentRecorded(provider, {
    helper: "0x00b7070314844e8d50bda4f196ad0e9330a989c741105adaa99846bc9812b752",
    reportIdHash: num.toHex(hash.starknetKeccak("report-1")),
    intervalMs: 1,
    timeoutMs: 5_000,
  });
  assert.equal(found, "0xabc");
  assert.equal(seenFilters[0].keys.length, 2, "filters by event selector and report id hash");
  assert.equal(seenFilters[0].keys[0][0], num.toHex(hash.starknetKeccak("CommitmentRecorded")));
  assert.match(seenFilters[0].address, /^0x[a-f1-9]/, "helper address is sent in wallet-felt form");
});

test("commitment event watcher stops when the wallet already settled", async () => {
  const found = await waitForCommitmentRecorded(
    {
      getBlockNumber: async () => 1,
      getEvents: async () => {
        throw new Error("must not poll after settlement");
      },
    },
    {
      helper: "0x4",
      reportIdHash: "0x5",
      intervalMs: 1,
      timeoutMs: 50,
      isSettled: () => true,
    },
  );
  assert.equal(found, null);
});

test("wallet vote typed data binds post, intent, direction, and Sepolia", async () => {
  let captured: any;
  const account = {
    signMessage: async (typedData: unknown) => {
      captured = typedData;
      return ["0x1", "0x2"];
    },
  } as never;
  assert.deepEqual(await signVote(account, {
    postId: "post-1",
    direction: "down",
    intentId: "intent-1",
  }), ["0x1", "0x2"]);
  assert.equal(captured.domain.chainId, "SN_SEPOLIA");
  assert.deepEqual(captured.message, {
    postId: "post-1",
    direction: "down",
    intentId: "intent-1",
  });
});
