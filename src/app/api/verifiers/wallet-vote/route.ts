import { NextResponse } from "next/server";
import { verifyWalletVoteOnChain } from "@/server/chain-verifiers";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const input = await request.json();
  const result = await verifyWalletVoteOnChain(input);
  return NextResponse.json(result);
}
