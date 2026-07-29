import assert from "node:assert/strict";
import { test } from "node:test";
import { sha256HexBytes } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import { KuboReplicationTarget } from "./ipfs-store";

const BYTES = new Uint8Array(300_000).fill(0x61);
const EXPECTED_CID = cidV1FromSha256Hex(sha256HexBytes(BYTES));
const BLOCK_PUT_URL =
  "http://127.0.0.1:5001/api/v0/block/put?cid-codec=raw&mhtype=sha2-256&mhlen=-1&pin=true&allow-big-block=false";

test("Kubo replication stores a payload beyond the add chunk boundary as one exact raw block", async () => {
  let requestedUrl: string | undefined;
  const fetchImpl: typeof fetch = async (input, init) => {
    requestedUrl = input.toString();
    assert.equal(init?.method, "POST");
    assert.ok(init?.body instanceof FormData);
    assert.equal(new Headers(init.headers).has("content-type"), false);
    assert.deepEqual(Array.from(init.body.keys()), ["file"]);
    const file = init.body.get("file");
    assert.ok(file instanceof File);
    assert.equal(file.name, "artifact.json");
    assert.equal(file.type, "application/octet-stream");
    assert.deepEqual(new Uint8Array(await file.arrayBuffer()), BYTES);
    return new Response(JSON.stringify({ Key: EXPECTED_CID, Size: String(BYTES.length) }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
  const target = new KuboReplicationTarget("http://127.0.0.1:5001/", fetchImpl);

  assert.deepEqual(await target.putBytes(BYTES), { cid: EXPECTED_CID });
  assert.equal(requestedUrl, BLOCK_PUT_URL);
});

test("Kubo replication rejects a CID that does not identify the supplied bytes", async () => {
  const fetchImpl: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        Key: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        Size: "0",
      }),
      { status: 200, headers: { "content-type": "application/json" } },
    );

  await assert.rejects(
    new KuboReplicationTarget("http://127.0.0.1:5001", fetchImpl).putBytes(BYTES),
    /CID mismatch/,
  );
});

test("Kubo replication fails closed when the network request fails", async () => {
  const fetchImpl: typeof fetch = async () => {
    throw new TypeError("connection refused");
  };

  await assert.rejects(
    new KuboReplicationTarget("http://127.0.0.1:5001", fetchImpl).putBytes(BYTES),
    /Kubo request failed.*connection refused/,
  );
});

test("Kubo replication fails closed on a non-success response", async () => {
  const fetchImpl: typeof fetch = async () => new Response("gateway error", { status: 502 });

  await assert.rejects(
    new KuboReplicationTarget("http://127.0.0.1:5001", fetchImpl).putBytes(BYTES),
    /Kubo request failed with HTTP 502/,
  );
});

test("Kubo replication fails closed on a malformed success response", async () => {
  const malformedResponses = [
    new Response("not-json", { status: 200 }),
    new Response(JSON.stringify({ Size: "7" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    }),
  ];

  for (const response of malformedResponses) {
    const fetchImpl: typeof fetch = async () => response;
    await assert.rejects(
      new KuboReplicationTarget("http://127.0.0.1:5001", fetchImpl).putBytes(BYTES),
      /Malformed Kubo response/,
    );
  }
});
