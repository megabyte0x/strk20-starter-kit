import { NextResponse } from "next/server";
import { CANARY_SEPOLIA_STRK20_LANE } from "@/contracts/canaryCommitment";
import { reconcileTransferOnChain } from "@/server/chain-verifiers";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const input = await request.json();
  const poolAddress =
    process.env.NEXT_PUBLIC_CANARY_STRK20_POOL_ADDRESS ?? CANARY_SEPOLIA_STRK20_LANE.poolAddress;
  const result = await reconcileTransferOnChain(input, poolAddress);
  return NextResponse.json(result);
}
