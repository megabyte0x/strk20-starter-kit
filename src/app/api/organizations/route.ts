import { apiResponse } from "@/server/http";
import { getCanaryService } from "@/server/container";

export const runtime = "nodejs";

export async function GET() {
  return apiResponse(async () => ({ organizations: await getCanaryService().listOrganizations() }));
}
