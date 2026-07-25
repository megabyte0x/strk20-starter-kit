import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { hex, object, signature, string } from "@/server/validation";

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
      challengeId: string(body, "challengeId", { max: 160 }),
      reportHash: hex(body, "reportHash"),
      authorPublicKey: hex(body, "authorPublicKey"),
      signature: signature(body.signature),
    };
    return getCanaryService().claim(input);
  });
}
