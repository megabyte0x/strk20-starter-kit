export type FlowStep =
  | "inbox"
  | "submit"
  | "receipt"
  | "review"
  | "feed"
  | "post"
  | "claim"
  | "payout"
  | "complete";

export type AsyncStatus = "idle" | "pending" | "success" | "error";

export interface TokenConfig {
  symbol: string;
  address: string;
  decimals: number;
}

export interface Organization {
  id: string;
  slug: string;
  name: string;
  description: string;
  reportEncryptionPublicKey: JsonWebKey;
  supportedToken: TokenConfig;
  rewardPolicy: string;
  encryptionFingerprint?: string;
}

export interface EvidenceMetadata {
  name: string;
  type: string;
  size: number;
  lastModified: number;
}

export interface EvidencePayload extends EvidenceMetadata {
  encoding: "base64";
  contentBase64: string;
}

export interface ReportDraft {
  organizationId: string;
  body: string;
  evidence: EvidencePayload[];
}

export interface CiphertextEnvelope {
  version: "canary-envelope-v1";
  algorithm: "RSA-OAEP-256+A256GCM";
  ephemeralPublicKey: string;
  nonce: string;
  ciphertext: string;
}

export interface AuthorshipProof {
  canonicalReportHash: string;
  authorPublicKey: string;
  signature: { r: string; s: string };
}

export interface ConfidentialReportPackage {
  version: "canary-confidential-package-v1";
  canonicalReport: string;
  reportHash: string;
  authorPublicKey: string;
  authorSignature: { r: string; s: string };
}

export interface ProtectedReceipt {
  type: "canary-protected-receipt";
  version: 1;
  kdf: "PBKDF2-SHA-256";
  iterations: number;
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface ReceiptPayload extends AuthorshipProof {
  type: "canary-receipt-payload";
  version: 1;
  reportId: string;
  organizationId: string;
  coordinates: string;
  reportHash: string;
  encryptedDigest: string;
  authorSecret: string;
  createdAt: string;
}

export interface StoredReport extends AuthorshipProof {
  id: string;
  organizationId: string;
  reportHash: string;
  encryptedDigest: string;
  coordinates: string;
  createdAt: string;
  status: "submitted" | "published";
  ciphertextEnvelope: CiphertextEnvelope;
}

interface PublicPostBase {
  id: string;
  reportId: string;
  organizationId: string;
  headline: string;
  disclosure: string;
  evidence: EvidencePayload[];
  publishedAt: string;
  upvotes: number;
  downvotes: number;
  supportScore: number;
  hotRank: number;
  token: TokenConfig;
}

export type PublicPost = PublicPostBase & (
  | {
      publicationStatus: "anchored";
      releasedArtifactCid: string;
      anchor: {
        transactionHash: string;
        replication: "local" | "replicated" | "failed";
        verification: "anchored";
      };
      publicationRetryable?: never;
    }
  | {
      publicationStatus: "demo";
      releasedArtifactCid: string;
      anchor: {
        transactionHash?: never;
        replication: "local" | "replicated" | "failed";
        verification: "local-demo";
      };
      publicationRetryable?: never;
    }
  | {
      publicationStatus: "pending";
      releasedArtifactCid?: never;
      anchor?: never;
      publicationRetryable?: never;
    }
  | {
      publicationStatus: "failed";
      releasedArtifactCid?: never;
      anchor?: never;
      publicationRetryable: boolean;
    }
);

export interface Challenge {
  id: string;
  reportId: string;
  message: string;
  messageHash: string;
  expiresAt: string;
  state: "fresh" | "expired" | "consumed";
}

export interface VerifiedClaim {
  id: string;
  reportId: string;
  organizationId: string;
  challengeId: string;
  claimToken: string;
  expiresAt: string;
  rewardAddress: string;
  amountBaseUnits: string;
  token: TokenConfig;
  verifiedAt: string;
  state: "verified" | "paying" | "paid";
}

export interface ConfirmedTransfer {
  transactionHash: string;
  amount: string;
  token: TokenConfig;
  recipient: string;
  confirmedAt: string;
  demo: boolean;
}

export interface ServiceErrorEnvelope {
  error?: string | { code?: string; message?: string };
  message?: string;
  code?: string;
}
