import { malformed } from "@/domain/errors";
import type { CanaryService } from "./canary-service";
import { apiResponse } from "./http";

export function createFeedHandler(
  resolveService: () => Pick<CanaryService, "listFeed">,
) {
  return async function feedHandler(request: Request) {
    return apiResponse(async () => {
      const requestedSort = new URL(request.url).searchParams.get("sort");
      if (requestedSort !== null && requestedSort !== "hot" && requestedSort !== "new") {
        throw malformed("sort must be hot or new", "sort");
      }
      return { posts: await resolveService().listFeed(requestedSort ?? "hot") };
    });
  };
}

export function createPostHandler(
  resolveService: () => Pick<CanaryService, "getPublicPost">,
) {
  return async function postHandler(
    _request: Request,
    context: { params: Promise<{ postId: string }> },
  ) {
    return apiResponse(async () => {
      const { postId } = await context.params;
      return resolveService().getPublicPost(postId);
    });
  };
}
