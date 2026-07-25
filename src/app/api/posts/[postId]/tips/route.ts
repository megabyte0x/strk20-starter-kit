import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { hex, object, positiveInteger } from "@/server/validation";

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
      payerWalletAddress: hex(body, "payerWalletAddress"),
      amount: positiveInteger(body, "amount"),
      transactionHash: hex(body, "transactionHash"),
    };
    return getCanaryService().tip(input);
  }, 201);
}
