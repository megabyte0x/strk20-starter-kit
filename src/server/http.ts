import { DomainError } from "@/domain/errors";

export async function readJson(request: Request): Promise<unknown> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new DomainError("MALFORMED_INPUT", "Content-Type must be application/json", 400);
  }
  try {
    return await request.json();
  } catch {
    throw new DomainError("MALFORMED_INPUT", "Request body is not valid JSON", 400);
  }
}

export async function apiResponse<T>(operation: () => Promise<T>, successStatus = 200) {
  try {
    return Response.json(await operation(), { status: successStatus });
  } catch (error) {
    if (
      error instanceof DomainError ||
      (error instanceof Error &&
        "code" in error &&
        "status" in error &&
        typeof error.code === "string" &&
        typeof error.status === "number")
    ) {
      const domainError = error as DomainError;
      return Response.json(
        {
          error: {
            code: domainError.code,
            message: domainError.message,
            ...(domainError.details ? { details: domainError.details } : {}),
          },
        },
        { status: domainError.status },
      );
    }
    return Response.json(
      { error: { code: "INTERNAL_FAILURE", message: "The request could not be completed" } },
      { status: 500 },
    );
  }
}
