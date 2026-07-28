import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { sha256Hex } from "@/domain/canonical";
import { ec, num } from "starknet";
import {
  DemoCommitmentVerifier,
  DemoStrk20Reconciler,
  DemoWalletVoteVerifier,
  HttpCommitmentVerifier,
  HttpStrk20Reconciler,
  HttpWalletVoteVerifier,
} from "./adapters";
import { GET as listReports, POST as submitReport } from "@/app/api/reports/route";
import { canaryRuntimeMode, resetCanaryServiceForTests } from "./container";

const commitmentInput = {
  chainId: "SN_SEPOLIA" as const,
  helperAddress: "0x444",
  tokenAddress: "0x555",
  amount: "0x1",
  organizationId: "org-1",
  reportId: "report-1",
  reportHash: "0x1",
  encryptedDigest: "0x4",
  authorPublicKey: "0x2",
  storageCid: "sha256-test",
  transactionHash: "0x3",
};

test("runtime mode keeps a configured local service in explicit demo mode", () => {
  const previous = process.env.CANARY_DEMO_MODE;
  try {
    process.env.CANARY_DEMO_MODE = "true";
    assert.equal(canaryRuntimeMode(), "demo");
    process.env.CANARY_DEMO_MODE = "false";
    assert.equal(canaryRuntimeMode(), "service");
  } finally {
    if (previous === undefined) delete process.env.CANARY_DEMO_MODE;
    else process.env.CANARY_DEMO_MODE = previous;
  }
});

test("real commitment verifier requires the exact verified Sepolia coordinates", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = (async () => new Response(JSON.stringify({
      confirmed: true,
      ...commitmentInput,
    }))) as typeof fetch;
    assert.deepEqual(
      await new HttpCommitmentVerifier("https://verifier.example/commitments").verify(commitmentInput),
      { kind: "chain", status: "confirmed" },
    );

    globalThis.fetch = (async () => new Response(JSON.stringify({
      confirmed: true,
      ...commitmentInput,
      amount: "0x2",
    }))) as typeof fetch;
    assert.deepEqual(
      await new HttpCommitmentVerifier("https://verifier.example/commitments").verify(commitmentInput),
      { kind: "chain", status: "failed", reason: "commitment_mismatch" },
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("real adapters fail closed when verifier configuration is absent", async () => {
  await assert.rejects(new HttpCommitmentVerifier().verify(commitmentInput), (error: unknown) => {
    return (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "UNCONFIRMED_TRANSACTION"
    );
  });
  await assert.rejects(
    new HttpStrk20Reconciler().reconcile({
      action: "tip",
      transactionHash: "0x3",
      organizationId: "org-1",
      postId: "post-1",
      tokenAmount: "100",
    }),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "RECONCILIATION_FAILURE",
  );
  await assert.rejects(
    new HttpWalletVoteVerifier().verify({
      walletAddress: "0xabc",
      postId: "post-1",
      direction: "up",
      intentId: "intent-1",
      typedData: {},
      signature: ["0x1", "0x2"],
    }),
    (error: unknown) =>
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "SIGNATURE_FAILURE",
  );
});

test("demo adapters cannot be mistaken for real chain confirmation", async () => {
  const commitment = await new DemoCommitmentVerifier().verify(commitmentInput);
  assert.deepEqual(commitment, { kind: "demo", status: "demo_confirmed" });
  const transfer = await new DemoStrk20Reconciler().reconcile({
    action: "tip",
    transactionHash: "0x3",
    organizationId: "org-1",
    postId: "post-1",
    tokenAmount: "100",
  });
  assert.deepEqual(transfer, {
    kind: "demo",
    transactionStatus: "demo_confirmed",
    reconciled: true,
  });
  const vote = await new DemoWalletVoteVerifier().verify({
    walletAddress: "0xabc",
    postId: "post-1",
    direction: "up",
    intentId: "intent-1",
    typedData: {},
    signature: ["0x1", "0x2"],
  });
  assert.deepEqual(vote, { kind: "demo", valid: true });
});

test("route validation returns structured safe errors before touching persistence", async () => {
  const response = await submitReport(
    new Request("http://localhost/api/reports", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ organizationId: "org-1" }),
    }),
  );
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), {
    error: {
      code: "MALFORMED_INPUT",
      message: "reportHash must be a string",
      details: { field: "reportHash" },
    },
  });

  const wrongContentType = await submitReport(
    new Request("http://localhost/api/reports", { method: "POST", body: "not-json" }),
  );
  assert.equal(wrongContentType.status, 400);
  const body = (await wrongContentType.json()) as { error: { code: string } };
  assert.equal(body.error.code, "MALFORMED_INPUT");
});

test("organization report route returns ciphertext but no plaintext, private key, or secret", async () => {
  const directory = await mkdtemp(path.join(os.tmpdir(), "canary-route-test-"));
  const previous = { ...process.env };
  try {
    process.env.CANARY_DEMO_MODE = "true";
    process.env.CANARY_DATA_DIR = directory;
    process.env.CANARY_SERVER_SECRET = "route-test-secret-with-at-least-thirty-two-characters";
    process.env.CANARY_REWARD_TOKEN_ADDRESS = "0x555";
    process.env.CANARY_REWARD_TOKEN_SYMBOL = "TST";
    resetCanaryServiceForTests();
    const envelope = {
      version: "canary-envelope-v1" as const,
      algorithm: "x25519-xsalsa20-poly1305",
      ephemeralPublicKey: "public-ephemeral-key",
      nonce: "public-nonce",
      ciphertext: "encrypted-only-content",
    };
    const authorSecret = "0x123456789";
    const reportHash = "0x987";
    const authorSignature = ec.starkCurve.sign(reportHash, authorSecret);
    const created = await submitReport(
      new Request("http://localhost/api/reports", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          organizationId: "canary-demo-org",
          reportId: "route-report-1",
          encryptedDigest: sha256Hex(envelope),
          reportHash,
          authorPublicKey: ec.starkCurve.getStarkKey(authorSecret),
          authorSignature: {
            r: num.toHex(authorSignature.r),
            s: num.toHex(authorSignature.s),
          },
          commitmentTransactionHash: "0x111",
          envelope,
        }),
      }),
    );
    assert.equal(created.status, 201);
    const response = await listReports(new Request("http://localhost/api/reports"));
    assert.equal(response.status, 200);
    const payload = (await response.json()) as {
      reports: Array<{ authorPublicKey: string; authorSignature: { r: string; s: string } }>;
    };
    assert.equal(payload.reports[0]?.authorPublicKey, ec.starkCurve.getStarkKey(authorSecret));
    assert.deepEqual(payload.reports[0]?.authorSignature, {
      r: num.toHex(authorSignature.r),
      s: num.toHex(authorSignature.s),
    });
    const json = JSON.stringify(payload);
    assert.equal(json.includes("encrypted-only-content"), true);
    assert.equal(json.includes("public-ephemeral-key"), true);
    for (const forbidden of [
      "report plaintext must never appear",
      "commitmentTransactionHash",
      "route-test-secret",
      "privateKey",
      "viewingKey",
    ]) {
      assert.equal(json.includes(forbidden), false, forbidden);
    }
  } finally {
    resetCanaryServiceForTests();
    process.env = previous;
    await rm(directory, { recursive: true });
  }
});
