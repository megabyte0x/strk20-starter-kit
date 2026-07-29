import type {
  PublicEvidence,
  PublicReportPackage,
  ReleasedReportArtifact,
  StarkSignature,
} from "./types";

const ARTIFACT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/;
const CANONICAL_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const CANONICAL_FELT = /^0x(?:0|[1-9a-f][0-9a-f]*)$/;
const CANONICAL_HEX = /^0x[0-9a-f]+$/;
const RELEASED_REPORT_FIELDS = [
  "version",
  "postId",
  "reportId",
  "organizationId",
  "reportHash",
  "authorPublicKey",
  "releaseSignature",
  "publishedAt",
  "confirmationKind",
  "publicPackage",
] as const;
const PUBLIC_PACKAGE_FIELDS = ["title", "summary", "body", "evidence"] as const;
const EVIDENCE_FIELDS = ["label", "url", "content"] as const;
const SIGNATURE_FIELDS = ["r", "s"] as const;

function exactObject(
  value: unknown,
  fields: readonly string[],
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const allowed = new Set(fields);
  const keys = Reflect.ownKeys(value);
  return keys.length === fields.length && keys.every((key) =>
    typeof key === "string" &&
    allowed.has(key) &&
    Object.prototype.propertyIsEnumerable.call(value, key));
}

function objectWithAllowedFields(
  value: unknown,
  allowedFields: readonly string[],
  requiredFields: readonly string[],
): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const allowed = new Set(allowedFields);
  const keys = Reflect.ownKeys(value);
  return requiredFields.every((field) => Object.hasOwn(value, field)) && keys.every((key) =>
    typeof key === "string" &&
    allowed.has(key) &&
    Object.prototype.propertyIsEnumerable.call(value, key));
}

function boundedString(value: unknown, minimum: number, maximum: number): value is string {
  return typeof value === "string" && value.length >= minimum && value.length <= maximum;
}

function validArtifactId(value: unknown): value is string {
  return typeof value === "string" && ARTIFACT_ID.test(value);
}

function validCanonicalTimestamp(value: unknown): value is string {
  if (typeof value !== "string" || !CANONICAL_TIMESTAMP.test(value)) return false;
  const timestamp = Date.parse(value);
  return Number.isFinite(timestamp) && new Date(timestamp).toISOString() === value;
}

function canonicalFelt(value: unknown): value is string {
  return typeof value === "string" && value.length <= 66 && CANONICAL_FELT.test(value);
}

function canonicalHex(value: unknown): value is string {
  return typeof value === "string" && value.length <= 132 && CANONICAL_HEX.test(value);
}

function starkSignature(value: unknown): value is StarkSignature {
  return exactObject(value, SIGNATURE_FIELDS) &&
    canonicalFelt(value.r) &&
    canonicalFelt(value.s);
}

function publicEvidence(value: unknown): value is PublicEvidence {
  if (!objectWithAllowedFields(value, EVIDENCE_FIELDS, ["label"])) return false;
  const hasUrl = Object.hasOwn(value, "url");
  const hasContent = Object.hasOwn(value, "content");
  return boundedString(value.label, 1, 180) &&
    (!hasUrl || boundedString(value.url, 1, 2_048)) &&
    (!hasContent || boundedString(value.content, 1, 100_000)) &&
    (hasUrl || hasContent);
}

function publicReportPackage(value: unknown): value is PublicReportPackage {
  return exactObject(value, PUBLIC_PACKAGE_FIELDS) &&
    boundedString(value.title, 1, 180) &&
    boundedString(value.summary, 1, 2_000) &&
    boundedString(value.body, 1, 250_000) &&
    Array.isArray(value.evidence) &&
    value.evidence.length <= 50 &&
    value.evidence.every(publicEvidence);
}

export function isReleasedReportArtifactStructure(
  value: unknown,
): value is ReleasedReportArtifact {
  return exactObject(value, RELEASED_REPORT_FIELDS) &&
    value.version === "canary-released-report-v1" &&
    validArtifactId(value.postId) &&
    validArtifactId(value.reportId) &&
    validArtifactId(value.organizationId) &&
    canonicalFelt(value.reportHash) &&
    canonicalHex(value.authorPublicKey) &&
    starkSignature(value.releaseSignature) &&
    validCanonicalTimestamp(value.publishedAt) &&
    (value.confirmationKind === "chain" || value.confirmationKind === "demo") &&
    publicReportPackage(value.publicPackage);
}
