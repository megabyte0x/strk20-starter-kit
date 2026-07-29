import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { publicationRequest } from "@/server/validation";

export const runtime = "nodejs";

export async function POST(
  request: Request,
  context: { params: Promise<{ reportId: string }> },
) {
  return apiResponse(async () => {
    const { reportId } = await context.params;
    return getCanaryService().publishReport(
      publicationRequest(await readJson(request), reportId),
    );
  }, 201);
}
