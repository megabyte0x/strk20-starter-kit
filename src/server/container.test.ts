import assert from "node:assert/strict";
import { test } from "node:test";
import type { ContentStore } from "./ports";
import type { Organization } from "@/domain/types";
import { LocalContentAddressedStore } from "./content-store";
import { ReplicatingContentStore } from "./replicating-store";
import {
  buildAvailabilityRuntimeConfig,
  createCanaryService,
  selectContentStore,
} from "./container";

const organization: Organization = {
  id: "org-1",
  name: "Test",
  slug: "test",
  encryptionPublicKey: "0x1",
  rewardTokenAddress: "0x2",
  rewardTokenSymbol: "TST",
  minimumTip: "1",
  active: true,
  createdAt: "2026-07-29T00:00:00.000Z",
};

function serviceOptions(mode: "real" | "demo") {
  return {
    dataDirectory: "/tmp/canary-container-service",
    organization,
    serverSecret: "test-secret-with-at-least-thirty-two-characters",
    chainId: "SN_SEPOLIA",
    commitmentConfig: { chainId: "SN_SEPOLIA" as const, helperAddress: "0x3", tokenAddress: "0x2", amount: "0x1" },
    availabilityConfig: mode === "real"
      ? { mode: "real" as const, publicationHelperAddress: "0x4" }
      : { mode: "demo" as const },
    commitmentVerifier: { async verify() { return { kind: "chain" as const, status: "confirmed" as const }; } },
    reconciler: { async reconcile() { return { kind: "chain" as const, transactionStatus: "confirmed" as const, reconciled: true }; } },
    walletVoteVerifier: { async verify() { return { kind: "chain" as const, valid: true }; } },
  };
}

const serverHelper = "CANARY_PUBLICATION_HELPER_ADDRESS";
const browserHelper = "NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS";

test("real availability rejects a missing server publication helper", () => {
  assert.throws(
    () =>
      buildAvailabilityRuntimeConfig("real", {
        NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS: "0x123",
      }),
    new RegExp(`${serverHelper} is required`),
  );
});

test("real availability rejects a missing browser publication helper", () => {
  assert.throws(
    () =>
      buildAvailabilityRuntimeConfig("real", {
        CANARY_PUBLICATION_HELPER_ADDRESS: "0x123",
      }),
    new RegExp(`${browserHelper} is required`),
  );
});

test("real availability rejects zero and malformed publication helpers", () => {
  for (const [field, value] of [
    [serverHelper, "0x0"],
    [browserHelper, "0x0"],
    [serverHelper, "123"],
    [browserHelper, "0xnothex"],
  ] as const) {
    assert.throws(
      () =>
        buildAvailabilityRuntimeConfig("real", {
          CANARY_PUBLICATION_HELPER_ADDRESS: field === serverHelper ? value : "0x123",
          NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS:
            field === browserHelper ? value : "0x123",
        }),
      new RegExp(field),
      `${field}=${value}`,
    );
  }
});

test("real availability rejects numerically different publication helpers", () => {
  assert.throws(
    () =>
      buildAvailabilityRuntimeConfig("real", {
        CANARY_PUBLICATION_HELPER_ADDRESS: "0x123",
        NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS: "0x124",
      }),
    /publication helper addresses must match/,
  );
});

test("real availability accepts normalized-equal helpers and returns one canonical address", () => {
  assert.deepEqual(
    buildAvailabilityRuntimeConfig("real", {
      CANARY_PUBLICATION_HELPER_ADDRESS: "0x000ABC",
      NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS: "0xabc",
    }),
    {
      mode: "real",
      publicationHelperAddress:
        "0x0000000000000000000000000000000000000000000000000000000000000abc",
    },
  );
});

test("demo availability may omit publication helpers without inventing an address", () => {
  assert.deepEqual(buildAvailabilityRuntimeConfig("demo", {}), { mode: "demo" });
});

test("content storage defaults to local when the IPFS API URL is absent or blank", () => {
  for (const ipfsApiUrl of [undefined, "", "   "]) {
    assert.ok(
      selectContentStore({ dataDirectory: "/tmp/canary-container-local", ipfsApiUrl }) instanceof
        LocalContentAddressedStore,
    );
  }
});

test("a nonblank IPFS API URL selects one replicating store without making a request", () => {
  const store = selectContentStore({
    dataDirectory: "/tmp/canary-container-ipfs",
    ipfsApiUrl: "https://ipfs.example/",
  });

  assert.ok(store instanceof ReplicatingContentStore);
});

test("an explicitly injected content store overrides IPFS configuration", () => {
  const injected: ContentStore = {
    async putEncryptedEnvelope() {
      return { cid: "injected-encrypted" };
    },
    async putPublicArtifact() {
      return { cid: "injected-artifact" };
    },
  };

  assert.equal(
    selectContentStore({
      dataDirectory: "/tmp/canary-container-override",
      ipfsApiUrl: "https://ipfs.example/",
      contentStore: injected,
    }),
    injected,
  );
});

test("real service construction requires an RPC source while demo uses explicit local adapters", () => {
  assert.throws(
    () => createCanaryService(serviceOptions("real")),
    /CANARY_SERVER_RPC_URL is required/,
  );
  assert.doesNotThrow(() => createCanaryService(serviceOptions("demo")));
});
