import type { TipRecord, VoteRecord } from "./types";

const REDDIT_EPOCH_SECONDS = 1_134_028_003;

export function compareCodeUnits(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

export function walletTipPoints(walletTips: bigint, minimumTip: bigint): number {
  if (minimumTip <= 0n) {
    throw new Error("minimumTip must be positive");
  }
  if (walletTips < minimumTip) return 0;

  let ratio = walletTips / minimumTip;
  let floorLog2 = 0;
  while (ratio > 1n) {
    ratio >>= 1n;
    floorLog2 += 1;
  }
  return Math.min(5, 1 + floorLog2);
}

export function tipBoostForPost(
  postId: string,
  tips: readonly TipRecord[],
  minimumTip: bigint,
): number {
  const aggregate = new Map<string, bigint>();
  for (const tip of tips) {
    if (
      tip.postId !== postId ||
      tip.status !== "confirmed" ||
      !tip.reconciled ||
      tip.confirmationKind !== "chain"
    ) {
      continue;
    }
    aggregate.set(tip.walletId, (aggregate.get(tip.walletId) ?? 0n) + BigInt(tip.amount));
  }
  return Math.min(
    25,
    [...aggregate.values()].reduce(
      (sum, amount) => sum + walletTipPoints(amount, minimumTip),
      0,
    ),
  );
}

export function voteTotals(postId: string, votes: readonly VoteRecord[]) {
  let upvotes = 0;
  let downvotes = 0;
  for (const vote of votes) {
    if (vote.postId !== postId) continue;
    if (vote.direction === "up") upvotes += 1;
    if (vote.direction === "down") downvotes += 1;
  }
  return { upvotes, downvotes, netVotes: upvotes - downvotes };
}

export function redditHot(score: number, publishedAt: string): number {
  const order = Math.log10(Math.max(Math.abs(score), 1));
  const sign = score > 0 ? 1 : score < 0 ? -1 : 0;
  const seconds = Math.floor(new Date(publishedAt).getTime() / 1000) - REDDIT_EPOCH_SECONDS;
  return Number((sign * order + seconds / 45_000).toFixed(7));
}

export function rankPost(input: {
  postId: string;
  publishedAt: string;
  votes: readonly VoteRecord[];
  tips: readonly TipRecord[];
  minimumTip: bigint;
}) {
  const totals = voteTotals(input.postId, input.votes);
  const tipBoost = tipBoostForPost(input.postId, input.tips, input.minimumTip);
  const supportScore = totals.netVotes + tipBoost;
  return {
    ...totals,
    tipBoost,
    supportScore,
    hotScore: redditHot(supportScore, input.publishedAt),
  };
}
