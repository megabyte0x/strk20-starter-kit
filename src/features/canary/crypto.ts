import { ec, hash, num } from "starknet";
import type {
  AuthorshipProof,
  CiphertextEnvelope,
  ConfidentialReportPackage,
  EvidenceMetadata,
  EvidencePayload,
  ProtectedReceipt,
  ReceiptPayload,
  ReportDraft,
} from "./types";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
export const RECEIPT_PBKDF2_ITERATIONS = 310_000;

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let index = 0; index < bytes.length; index += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));
  }
  return btoa(binary);
}

export function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer as ArrayBuffer;
}

function bytesToHex(bytes: Uint8Array): string {
  return `0x${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

function normalizeText(value: string): string {
  return value
    .normalize("NFKC")
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[\t ]+$/g, ""))
    .join("\n")
    .trim();
}

function canonicalEvidence(evidence: EvidencePayload[]): EvidencePayload[] {
  return evidence
    .map(({ name, type, size, lastModified, encoding, contentBase64 }) => ({
      name: normalizeText(name),
      type: type.toLowerCase().trim() || "application/octet-stream",
      size,
      lastModified,
      encoding,
      contentBase64,
    }))
    .sort((left, right) => {
      const leftKey = `${left.name}\u0000${left.type}\u0000${left.size}\u0000${left.lastModified}\u0000${left.contentBase64}`;
      const rightKey = `${right.name}\u0000${right.type}\u0000${right.size}\u0000${right.lastModified}\u0000${right.contentBase64}`;
      return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
    });
}

export function createConfidentialReportPackage(
  canonicalReport: string,
  authorship: AuthorshipProof,
): ConfidentialReportPackage {
  return {
    version: "canary-confidential-package-v1",
    canonicalReport,
    reportHash: authorship.canonicalReportHash,
    authorPublicKey: authorship.authorPublicKey,
    authorSignature: authorship.signature,
  };
}

export function validateConfidentialReportPackage(
  plaintext: string,
  expected?: { reportHash?: string; authorPublicKey?: string; authorSignature?: { r: string; s: string } },
): ConfidentialReportPackage {
  let value: ConfidentialReportPackage;
  try {
    value = JSON.parse(plaintext) as ConfidentialReportPackage;
  } catch {
    throw new Error("Decrypted report package is not valid JSON.");
  }
  if (
    value.version !== "canary-confidential-package-v1" ||
    typeof value.canonicalReport !== "string" ||
    typeof value.reportHash !== "string" ||
    typeof value.authorPublicKey !== "string" ||
    !value.authorSignature?.r ||
    !value.authorSignature?.s
  ) {
    throw new Error("Decrypted report package is incomplete or unsupported.");
  }
  if (hashCanonicalReport(value.canonicalReport) !== value.reportHash) {
    throw new Error("Decrypted report hash does not match its canonical payload.");
  }
  if (expected?.reportHash && expected.reportHash !== value.reportHash) {
    throw new Error("Decrypted report hash does not match the committed record.");
  }
  if (expected?.authorPublicKey && expected.authorPublicKey !== value.authorPublicKey) {
    throw new Error("Decrypted author key does not match the committed record.");
  }
  if (
    expected?.authorSignature &&
    (expected.authorSignature.r !== value.authorSignature.r ||
      expected.authorSignature.s !== value.authorSignature.s)
  ) {
    throw new Error("Decrypted author signature does not match the committed record.");
  }
  const signature = new ec.starkCurve.Signature(
    num.toBigInt(value.authorSignature.r),
    num.toBigInt(value.authorSignature.s),
  );
  if (!ec.starkCurve.verify(signature, value.reportHash, value.authorPublicKey)) {
    throw new Error("Decrypted author signature is invalid.");
  }
  return value;
}

export function canonicalizeReport(draft: ReportDraft): string {
  return JSON.stringify({
    version: 1,
    organizationId: draft.organizationId.trim(),
    body: normalizeText(draft.body),
    evidence: canonicalEvidence(draft.evidence),
  });
}

export function hashCanonicalReport(canonicalReport: string): string {
  return num.toHex(hash.starknetKeccak(canonicalReport));
}

export function createAuthorship(canonicalReport: string): AuthorshipProof & { authorSecret: string } {
  const privateBytes = ec.starkCurve.utils.randomPrivateKey();
  const authorSecret = bytesToHex(privateBytes);
  const authorPublicKey = bytesToHex(ec.starkCurve.getPublicKey(authorSecret, true));
  const canonicalReportHash = hashCanonicalReport(canonicalReport);
  const signature = ec.starkCurve.sign(canonicalReportHash, authorSecret);
  return {
    canonicalReportHash,
    authorPublicKey,
    authorSecret,
    signature: { r: num.toHex(signature.r), s: num.toHex(signature.s) },
  };
}

export function signLocalChallenge(challengeHash: string, payload: ReceiptPayload) {
  const signature = ec.starkCurve.sign(challengeHash, payload.authorSecret);
  return {
    challengeHash,
    authorPublicKey: payload.authorPublicKey,
    signature: { r: num.toHex(signature.r), s: num.toHex(signature.s) },
  };
}

export async function signPublicRelease(payload: ReceiptPayload, publicPackage: unknown) {
  const publicPackageHash = await sha256CanonicalJson(publicPackage);
  const releaseHash = num.toHex(hash.starknetKeccak(canonicalJson({
    action: "canary-public-release",
    version: 1,
    reportId: payload.reportId,
    reportHash: payload.reportHash,
    publicPackageHash,
  })));
  const signature = ec.starkCurve.sign(releaseHash, payload.authorSecret);
  return { releaseHash, signature: { r: num.toHex(signature.r), s: num.toHex(signature.s) } };
}

export function verifyReceiptMatchesReport(payload: ReceiptPayload, canonicalReport: string): boolean {
  const reportHash = hashCanonicalReport(canonicalReport);
  if (reportHash !== payload.canonicalReportHash) return false;
  const signature = new ec.starkCurve.Signature(
    num.toBigInt(payload.signature.r),
    num.toBigInt(payload.signature.s),
  );
  return ec.starkCurve.verify(signature, payload.canonicalReportHash, payload.authorPublicKey);
}

function normalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeJson);
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .filter(([, entry]) => entry !== undefined)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([key, entry]) => [key, normalizeJson(entry)]),
    );
  }
  return value;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalizeJson(value));
}

export async function sha256CanonicalJson(value: unknown): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(canonicalJson(value)));
  return bytesToHex(new Uint8Array(digest));
}

export function createLocalIdentity() {
  const privateBytes = ec.starkCurve.utils.randomPrivateKey();
  const secret = bytesToHex(privateBytes);
  return { secret, publicKey: bytesToHex(ec.starkCurve.getPublicKey(secret, true)) };
}

export function signVoteIntent(
  identity: { secret: string; publicKey: string },
  input: { postId: string; direction: "up" | "down" | "none"; intentId: string },
) {
  const messageHash = num.toHex(hash.starknetKeccak(canonicalJson({
    action: "canary-vote",
    version: 1,
    ...input,
  })));
  const signature = ec.starkCurve.sign(messageHash, identity.secret);
  return {
    voterPublicKey: identity.publicKey,
    signature: { r: num.toHex(signature.r), s: num.toHex(signature.s) },
  };
}

export async function generateOrganizationEncryptionKeys(): Promise<{
  publicKey: JsonWebKey;
  privateKey: JsonWebKey;
}> {
  const keyPair = (await crypto.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["encrypt", "decrypt"],
  )) as CryptoKeyPair;
  return {
    publicKey: await crypto.subtle.exportKey("jwk", keyPair.publicKey),
    privateKey: await crypto.subtle.exportKey("jwk", keyPair.privateKey),
  };
}

export async function encryptForOrganization(
  plaintext: string,
  publicJwk: JsonWebKey,
): Promise<CiphertextEnvelope> {
  const publicKey = await crypto.subtle.importKey(
    "jwk",
    publicJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const contentKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
  ]);
  const rawContentKey = await crypto.subtle.exportKey("raw", contentKey);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    contentKey,
    encoder.encode(plaintext),
  );
  const wrappedKey = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, rawContentKey);
  return {
    version: "canary-envelope-v1",
    algorithm: "RSA-OAEP-256+A256GCM",
    ephemeralPublicKey: bytesToBase64(new Uint8Array(wrappedKey)),
    nonce: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

export async function decryptOrganizationEnvelope(
  envelope: CiphertextEnvelope,
  privateJwk: JsonWebKey,
): Promise<string> {
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );
  const rawContentKey = await crypto.subtle.decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    toArrayBuffer(base64ToBytes(envelope.ephemeralPublicKey)),
  );
  const contentKey = await crypto.subtle.importKey("raw", rawContentKey, "AES-GCM", false, [
    "decrypt",
  ]);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(base64ToBytes(envelope.nonce)) },
    contentKey,
    toArrayBuffer(base64ToBytes(envelope.ciphertext)),
  );
  return decoder.decode(plaintext);
}

async function deriveReceiptKey(password: string, salt: Uint8Array, usage: KeyUsage[]) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations: RECEIPT_PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    usage,
  );
}

export async function protectReceipt(
  payload: ReceiptPayload,
  password: string,
): Promise<ProtectedReceipt> {
  if (password.length < 10) throw new Error("Use at least 10 characters for the receipt password.");
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveReceiptKey(password, salt, ["encrypt"]);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(JSON.stringify(payload)),
  );
  return {
    type: "canary-protected-receipt",
    version: 1,
    kdf: "PBKDF2-SHA-256",
    iterations: RECEIPT_PBKDF2_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

export async function unlockReceipt(
  receipt: ProtectedReceipt,
  password: string,
): Promise<ReceiptPayload> {
  if (
    receipt.type !== "canary-protected-receipt" ||
    receipt.version !== 1 ||
    receipt.iterations !== RECEIPT_PBKDF2_ITERATIONS
  ) {
    throw new Error("Unsupported or modified Canary receipt.");
  }
  try {
    const key = await deriveReceiptKey(password, base64ToBytes(receipt.salt), ["decrypt"]);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(base64ToBytes(receipt.iv)) },
      key,
      toArrayBuffer(base64ToBytes(receipt.ciphertext)),
    );
    const payload = JSON.parse(decoder.decode(plaintext)) as ReceiptPayload;
    if (payload.type !== "canary-receipt-payload" || !payload.authorSecret || !payload.reportId) {
      throw new Error("Receipt payload is incomplete.");
    }
    return payload;
  } catch (error) {
    if (error instanceof Error && error.message === "Receipt payload is incomplete.") throw error;
    throw new Error("Invalid receipt or password.");
  }
}

export function downloadJson(filename: string, value: unknown): void {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export function downloadEvidence(evidence: EvidencePayload): void {
  const safeName = evidence.name.replace(/[\\/\u0000-\u001f\u007f]+/g, "_").slice(0, 180) || "evidence.bin";
  const blob = new Blob([toArrayBuffer(base64ToBytes(evidence.contentBase64))], {
    type: evidence.type || "application/octet-stream",
  });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = safeName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 0);
}

export async function readJsonFile<T>(file: File): Promise<T> {
  if (file.size > 512_000) throw new Error("This file is too large to be a Canary receipt or key.");
  try {
    return JSON.parse(await file.text()) as T;
  } catch {
    throw new Error("Choose a valid JSON file.");
  }
}
