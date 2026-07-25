import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { object } from "@/server/validation";

export const runtime = "nodejs";

export async function POST(
  request: Request,
  context: { params: Promise<{ postId: string }> },
) {
  return apiResponse(async () => {
    object(await readJson(request));
    const { postId } = await context.params;
    return getCanaryService().createChallenge(postId);
  }, 201);
}
