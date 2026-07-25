import { apiResponse } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { malformed } from "@/domain/errors";

export const runtime = "nodejs";

export async function GET(request: Request) {
  return apiResponse(async () => {
    const requestedSort = new URL(request.url).searchParams.get("sort");
    if (requestedSort !== null && requestedSort !== "hot" && requestedSort !== "new") {
      throw malformed("sort must be hot or new", "sort");
    }
    return { posts: await getCanaryService().listFeed(requestedSort ?? "hot") };
  });
}
