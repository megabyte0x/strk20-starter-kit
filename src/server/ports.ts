import type { CommitmentCoordinates } from "@/contracts/canaryCommitment";
import type {
  CiphertextEnvelope,
  ConfirmationKind,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
  TransferStatus,
  VoteDirection,
  WalletSignature,
} from "@/domain/types";

export interface ContentStore {
  putEncryptedEnvelope(envelope: CiphertextEnvelope): Promise<{ cid: string }>;
  putPublicArtifact(
    artifact: ReleasedReportArtifact | SignedSignalBatchArtifact,
  ): Promise<{
    cid: string;
    replication?: "local" | "replicated" | "failed";
  }>;
}

export interface ReplicationTarget {
  putBytes(bytes: Uint8Array): Promise<{ cid: string }>;
}

/** Read-only public seam; staged or unaccepted batches are never visible here. */
export interface FinalizedSignalReader {
  latest(): Promise<SignedSignalBatchArtifact | null>;
}

export interface PublicationAnchorVerificationInput {
  transactionHash: string;
  helperAddress: string;
  reportIdHash: string;
  artifactSha256: string;
  authorPublicKeyHash: string;
}

export interface PublicationAnchorVerifier {
  verifyReportPublished(
    input: PublicationAnchorVerificationInput,
  ): Promise<
    | { status: "accepted"; reportSequence: number }
    | { status: "pending" | "failed"; reason?: string }
  >;
}

export interface CommitmentVerification {
  kind: ConfirmationKind;
  status: "confirmed" | "demo_confirmed" | "failed";
  reason?: string;
}

export interface ChainCommitmentVerifier {
  verify(input: CommitmentCoordinates & { transactionHash: string }): Promise<CommitmentVerification>;
}

export interface TransferVerificationInput {
  action: "tip" | "payout";
  transactionHash: string;
  organizationId: string;
  postId: string;
  tokenAmount: string;
  payerWalletId?: string;
  destination?: string;
}

export interface TransferVerification {
  kind: ConfirmationKind;
  transactionStatus: TransferStatus;
  reconciled: boolean;
  reason?: string;
}

export interface Strk20Reconciler {
  reconcile(input: TransferVerificationInput): Promise<TransferVerification>;
}

export interface WalletVoteVerificationInput {
  walletAddress: string;
  postId: string;
  direction: VoteDirection;
  intentId: string;
  typedData: Record<string, unknown>;
  signature: WalletSignature;
}

export interface WalletVoteVerifier {
  verify(input: WalletVoteVerificationInput): Promise<{
    kind: ConfirmationKind;
    valid: boolean;
  }>;
}
