import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { object, publicPackage, signature } from "@/server/validation";

export const runtime = "nodejs";

export async function POST(
  request: Request,
  context: { params: Promise<{ reportId: string }> },
) {
  return apiResponse(async () => {
    const { reportId } = await context.params;
    const body = object(await readJson(request));
    const input = {
      reportId,
      publicPackage: publicPackage(body.publicPackage),
      signature: signature(body.signature),
    };
    return getCanaryService().publishReport(input);
  }, 201);
}
