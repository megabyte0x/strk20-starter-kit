import { NextResponse } from "next/server";
import { verifyCommitmentOnChain } from "@/server/chain-verifiers";

export const runtime = "nodejs";

export async function POST(request: Request) {
  const input = await request.json();
  const result = await verifyCommitmentOnChain(input);
  return NextResponse.json(result);
}
