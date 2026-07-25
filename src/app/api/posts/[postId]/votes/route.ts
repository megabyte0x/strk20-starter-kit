import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { hex, object, string, voteDirection, walletSignature } from "@/server/validation";

export const runtime = "nodejs";

export async function POST(
  request: Request,
  context: { params: Promise<{ postId: string }> },
) {
  return apiResponse(async () => {
    const { postId } = await context.params;
    const body = object(await readJson(request));
    const input = {
      postId,
      walletAddress: hex(body, "walletAddress"),
      direction: voteDirection(body),
      intentId: string(body, "intentId", { max: 160 }),
      signature: walletSignature(body.signature),
    };
    return getCanaryService().vote(input);
  });
}
