import assert from "node:assert/strict";
import test from "node:test";
import { GET } from "./route";

test("reader feed rejects unsupported ordering instead of silently changing the API contract", async () => {
  const response = await GET(new Request("http://canary.test/api/feed?sort=controversial"));
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), {
    error: {
      code: "MALFORMED_INPUT",
      message: "sort must be hot or new",
      details: { field: "sort" },
    },
  });
});
