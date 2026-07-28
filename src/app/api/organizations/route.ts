import { apiResponse } from "@/server/http";
import { canaryRuntimeMode, getCanaryService } from "@/server/container";

export const runtime = "nodejs";

export async function GET() {
  return apiResponse(async () => ({
    mode: canaryRuntimeMode(),
    organizations: await getCanaryService().listOrganizations(),
  }));
}
