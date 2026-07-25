import { malformed } from "@/domain/errors";
import type {
  CiphertextEnvelope,
  PublicEvidence,
  PublicReportPackage,
  StarkSignature,
  VoteDirection,
} from "@/domain/types";

export function object(input: unknown, field = "body"): Record<string, unknown> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw malformed(`${field} must be a JSON object`, field);
  }
  return input as Record<string, unknown>;
}

export function string(
  input: Record<string, unknown>,
  field: string,
  options: { min?: number; max?: number; pattern?: RegExp } = {},
): string {
  const value = input[field];
  if (typeof value !== "string") throw malformed(`${field} must be a string`, field);
  const min = options.min ?? 1;
  const max = options.max ?? 4096;
  if (value.length < min || value.length > max || (options.pattern && !options.pattern.test(value))) {
    throw malformed(`${field} has an invalid format`, field);
  }
  return value;
}

export function hex(input: Record<string, unknown>, field: string, max = 132): string {
  return string(input, field, { max, pattern: /^0x[0-9a-fA-F]+$/ });
}

export function positiveInteger(input: Record<string, unknown>, field: string): string {
  const value = string(input, field, { max: 78, pattern: /^[0-9]+$/ });
  if (BigInt(value) <= 0n) throw malformed(`${field} must be positive`, field);
  return value;
}

export function signature(input: unknown): StarkSignature {
  const value = object(input, "signature");
  return { r: hex(value, "r"), s: hex(value, "s") };
}

export function walletSignature(input: unknown): string[] {
  if (!Array.isArray(input) || input.length < 2 || input.length > 64) {
    throw malformed("signature must be a felt array with 2 to 64 entries", "signature");
  }
  return input.map((entry, index) => {
    if (typeof entry !== "string" || !/^0x[0-9a-fA-F]+$/.test(entry) || entry.length > 132) {
      throw malformed(`signature[${index}] must be a hex felt`, `signature[${index}]`);
    }
    return entry;
  });
}

export function ciphertextEnvelope(input: unknown): CiphertextEnvelope {
  const value = object(input, "envelope");
  if (value.version !== "canary-envelope-v1") {
    throw malformed("envelope.version must be canary-envelope-v1", "envelope.version");
  }
  return {
    version: "canary-envelope-v1",
    algorithm: string(value, "algorithm", { max: 120 }),
    ephemeralPublicKey: string(value, "ephemeralPublicKey", { max: 1024 }),
    nonce: string(value, "nonce", { max: 1024 }),
    ciphertext: string(value, "ciphertext", { max: 2_000_000 }),
  };
}

function evidence(input: unknown): PublicEvidence {
  const value = object(input, "evidence");
  const entry: PublicEvidence = { label: string(value, "label", { max: 180 }) };
  if (value.url !== undefined) entry.url = string(value, "url", { max: 2048 });
  if (value.content !== undefined) entry.content = string(value, "content", { max: 100_000 });
  if (!entry.url && !entry.content) {
    throw malformed("evidence requires url or content", "evidence");
  }
  return entry;
}

export function publicPackage(input: unknown): PublicReportPackage {
  const value = object(input, "publicPackage");
  if (!Array.isArray(value.evidence) || value.evidence.length > 50) {
    throw malformed("publicPackage.evidence must be an array with at most 50 entries", "publicPackage.evidence");
  }
  return {
    title: string(value, "title", { max: 180 }),
    summary: string(value, "summary", { max: 2_000 }),
    body: string(value, "body", { max: 250_000 }),
    evidence: value.evidence.map(evidence),
  };
}

export function voteDirection(input: Record<string, unknown>): VoteDirection {
  const value = input.direction;
  if (value !== "up" && value !== "down" && value !== "none") {
    throw malformed("direction must be up, down, or none", "direction");
  }
  return value;
}
