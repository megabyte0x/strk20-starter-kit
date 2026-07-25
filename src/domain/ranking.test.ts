import assert from "node:assert/strict";
import { test } from "node:test";
import type { TipRecord } from "./types";
import { tipBoostForPost, walletTipPoints } from "./ranking";

function tip(walletId: string, amount: string, overrides: Partial<TipRecord> = {}): TipRecord {
  return {
    id: `${walletId}-${amount}`,
    postId: "post-1",
    walletId,
    amount,
    transactionHash: `0x${amount}`,
    status: "confirmed",
    reconciled: true,
    confirmationKind: "chain",
    createdAt: "2026-07-25T00:00:00.000Z",
    ...overrides,
  };
}

test("wallet tip points use exact thresholds and the per-wallet cap", () => {
  assert.equal(walletTipPoints(99n, 100n), 0);
  assert.equal(walletTipPoints(100n, 100n), 1);
  assert.equal(walletTipPoints(199n, 100n), 1);
  assert.equal(walletTipPoints(200n, 100n), 2);
  assert.equal(walletTipPoints(400n, 100n), 3);
  assert.equal(walletTipPoints(800n, 100n), 4);
  assert.equal(walletTipPoints(1600n, 100n), 5);
  assert.equal(walletTipPoints(3200n, 100n), 5);
});

test("tips aggregate per wallet, cap globally, and ignore unconfirmed outcomes", () => {
  const tips = [
    tip("wallet-a", "50"),
    tip("wallet-a", "50", { id: "wallet-a-second", transactionHash: "0x51" }),
    ...Array.from({ length: 6 }, (_, index) => tip(`wallet-${index}`, "1600")),
    tip("failed", "999999", { status: "failed" }),
    tip("unreconciled", "999999", { reconciled: false }),
    tip("demo", "999999", { status: "demo_confirmed", confirmationKind: "demo" }),
  ];
  assert.equal(tipBoostForPost("post-1", tips, 100n), 25);
  assert.equal(tipBoostForPost("another-post", tips, 100n), 0);
});
