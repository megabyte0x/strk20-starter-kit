import { apiResponse } from "@/server/http";
import { getCanaryService } from "@/server/container";

export const runtime = "nodejs";

export async function GET(
  _request: Request,
  context: { params: Promise<{ postId: string }> },
) {
  return apiResponse(async () => {
    const { postId } = await context.params;
    return getCanaryService().getPublicPost(postId);
  });
}
