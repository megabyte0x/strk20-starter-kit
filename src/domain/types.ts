export type ConfirmationKind = "chain" | "demo";
export type ReportStatus = "pending" | "confirmed" | "demo_confirmed" | "failed";
export type VoteDirection = "up" | "down" | "none";
export type TransferStatus =
  | "pending"
  | "confirmed"
  | "demo_confirmed"
  | "failed"
  | "rejected"
  | "timed_out"
  | "reverted"
  | "reconciliation_failed";

export interface CiphertextEnvelope {
  version: "canary-envelope-v1";
  algorithm: string;
  ephemeralPublicKey: string;
  nonce: string;
  ciphertext: string;
}

export interface PublicEvidence {
  label: string;
  url?: string;
  content?: string;
}

export interface PublicReportPackage {
  title: string;
  summary: string;
  body: string;
  evidence: PublicEvidence[];
}

export interface ReleasedReportArtifact {
  version: "canary-released-report-v1";
  postId: string;
  reportId: string;
  organizationId: string;
  reportHash: string;
  authorPublicKey: string;
  releaseSignature: StarkSignature;
  publishedAt: string;
  confirmationKind: ConfirmationKind;
  publicPackage: PublicReportPackage;
}

export interface PublicVoteRecord {
  postId: string;
  direction: "up" | "down";
  intentId: string;
  walletAddress: string;
  signature: string[];
  chainId: string;
  updatedAt: string;
}

export interface SignalBatch {
  sequence: number;
  /** Exclusive zero-based ReportPublished sequence frontier. */
  reportCount: number;
  previousBatchSha256: string | null;
  generatedAt: string;
  votes: PublicVoteRecord[];
  tipAggregates: Array<{
    postId: string;
    tipBoost: number;
    walletTipPoints: number[];
    tipsOpen: boolean;
  }>;
}

export interface SignedSignalBatchArtifact {
  version: "canary-signed-signal-batch-v1";
  batch: SignalBatch;
  attestation: StarkSignature;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  encryptionPublicKey: string;
  rewardTokenAddress: string;
  rewardTokenSymbol: string;
  minimumTip: string;
  active: boolean;
  createdAt: string;
}

export interface ReportRecord {
  id: string;
  organizationId: string;
  reportHash: string;
  encryptedDigest: string;
  authorPublicKey: string;
  authorSignature: StarkSignature;
  envelope: CiphertextEnvelope;
  storageCid: string;
  commitmentTransactionHash: string;
  confirmationKind: ConfirmationKind;
  status: ReportStatus;
  createdAt: string;
  publishedAt?: string;
  postId?: string;
}

export interface PostRecord {
  id: string;
  reportId: string;
  organizationId: string;
  publicPackage: PublicReportPackage;
  publicPackageCid: string;
  publishedAt: string;
  confirmationKind: ConfirmationKind;
  payoutState: "open" | "pending" | "closed";
  payoutId?: string;
  releaseArtifact?: ReleasedReportArtifact;
  releaseArtifactCid?: string;
  releaseArtifactSha256?: string;
  releaseArtifactReplication?: "local" | "replicated" | "failed";
  anchorTransactionHash?: string;
  anchorReportSequence?: number;
  publicationStatus?: "pending" | "anchored" | "failed" | "demo";
  publicationFailureKind?: "retryable" | "terminal";
}

export interface VoteRecord {
  postId: string;
  walletId: string;
  direction: VoteDirection;
  intentHash: string;
  verificationKind: ConfirmationKind;
  updatedAt: string;
  voterAddress?: string;
  intentId?: string;
  signature?: WalletSignature;
  chainId?: string;
}

export interface TipRecord {
  id: string;
  postId: string;
  walletId: string;
  amount: string;
  transactionHash: string;
  status: TransferStatus;
  reconciled: boolean;
  confirmationKind: ConfirmationKind;
  createdAt: string;
}

export interface ChallengeRecord {
  id: string;
  postId: string;
  reportId: string;
  organizationId: string;
  reportHash: string;
  authorPublicKey: string;
  chainId: string;
  nonce: string;
  message: string;
  messageHash: string;
  expiresAt: string;
  status: "active" | "cancelled" | "consumed";
  createdAt: string;
  consumedAt?: string;
}

export interface PayoutRecord {
  id: string;
  postId: string;
  transactionHash: string;
  amount: string;
  status: TransferStatus;
  reconciled: boolean;
  confirmationKind: ConfirmationKind;
  claimTokenFingerprint: string;
  createdAt: string;
  updatedAt: string;
}

export interface DatabaseState {
  schemaVersion: 1;
  organizations: Organization[];
  reports: ReportRecord[];
  posts: PostRecord[];
  votes: VoteRecord[];
  tips: TipRecord[];
  challenges: ChallengeRecord[];
  payouts: PayoutRecord[];
}

export interface StarkSignature {
  r: string;
  s: string;
}

export type WalletSignature = string[];

export interface PublicOrganizationDto {
  id: string;
  name: string;
  slug: string;
  encryptionPublicKey: string;
  rewardTokenAddress: string;
  rewardTokenSymbol: string;
  minimumTip: string;
}

export interface PublicReportDto {
  id: string;
  organizationId: string;
  reportHash: string;
  encryptedDigest: string;
  authorPublicKey: string;
  authorSignature: StarkSignature;
  envelope: CiphertextEnvelope;
  storageCid: string;
  status: ReportStatus;
  confirmationKind: ConfirmationKind;
  createdAt: string;
  publishedAt?: string;
  postId?: string;
}

interface PublicPostDtoBase {
  id: string;
  reportId: string;
  organizationId: string;
  publicPackage: PublicReportPackage;
  publishedAt: string;
  confirmationKind: ConfirmationKind;
  upvotes: number;
  downvotes: number;
  netVotes: number;
  supportScore: number;
  hotScore: number;
  tipsOpen: boolean;
}

export type PublicPostDto = PublicPostDtoBase & (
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
