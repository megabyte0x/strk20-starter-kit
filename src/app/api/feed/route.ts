import { getCanaryService } from "@/server/container";
import { createFeedHandler } from "@/server/reader-route-handlers";

export const runtime = "nodejs";

export const GET = createFeedHandler(getCanaryService);
