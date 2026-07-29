export type ErrorCode =
  | "MALFORMED_INPUT"
  | "NOT_FOUND"
  | "CONFLICT"
  | "DUPLICATE_REPORT_PUBLICATION"
  | "SIGNATURE_FAILURE"
  | "CHALLENGE_EXPIRED"
  | "CHALLENGE_CONSUMED"
  | "UNCONFIRMED_TRANSACTION"
  | "RECONCILIATION_FAILURE"
  | "TIPS_CLOSED"
  | "INTERNAL_FAILURE";

export class DomainError extends Error {
  constructor(
    public readonly code: ErrorCode,
    message: string,
    public readonly status: number,
    public readonly details?: Record<string, string>,
  ) {
    super(message);
    this.name = "DomainError";
  }
}

export function malformed(message: string, field?: string): DomainError {
  return new DomainError(
    "MALFORMED_INPUT",
    message,
    400,
    field ? { field } : undefined,
  );
}

export function notFound(resource: string): DomainError {
  return new DomainError("NOT_FOUND", `${resource} was not found`, 404);
}

export function conflict(message: string): DomainError {
  return new DomainError("CONFLICT", message, 409);
}
