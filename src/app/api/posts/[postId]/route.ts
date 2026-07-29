import { getCanaryService } from "@/server/container";
import { createPostHandler } from "@/server/reader-route-handlers";

export const runtime = "nodejs";

export const GET = createPostHandler(getCanaryService);
