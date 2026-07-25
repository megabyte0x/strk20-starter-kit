import assert from "node:assert/strict";
import test from "node:test";
import { transition } from "./flow";

test("major flow transitions preserve pending, failure, recovery, and success states", () => {
  const idle = { step: "submit" as const, status: "idle" as const, message: "" };
  const pending = transition(idle, { type: "start", message: "Encrypting" });
  assert.equal(pending.status, "pending");
  const failed = transition(pending, { type: "fail", message: "Submission failed" });
  assert.deepEqual(failed, { step: "submit", status: "error", message: "Submission failed" });
  const retry = transition(failed, { type: "start", message: "Retrying" });
  assert.equal(retry.status, "pending");
  const success = transition(retry, { type: "succeed", step: "receipt", message: "Confirmed" });
  assert.deepEqual(success, { step: "receipt", status: "success", message: "Confirmed" });
});

