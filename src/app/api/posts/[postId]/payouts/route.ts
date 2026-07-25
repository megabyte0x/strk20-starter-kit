import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { hex, object, string } from "@/server/validation";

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
      claimToken: string(body, "claimToken", { max: 8192 }),
      rewardAddress: hex(body, "rewardAddress"),
      transactionHash: hex(body, "transactionHash"),
    };
    return getCanaryService().payout(input);
  }, 201);
}
