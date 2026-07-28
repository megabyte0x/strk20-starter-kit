import assert from "node:assert/strict";
import { test } from "node:test";
import type { ContentStore } from "./ports";
import { LocalContentAddressedStore } from "./content-store";
import { ReplicatingContentStore } from "./replicating-store";
import {
  buildAvailabilityRuntimeConfig,
  selectContentStore,
} from "./container";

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
    async putPublicPackage() {
      return { cid: "injected-package" };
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
