import type {
  CiphertextEnvelope,
  PublicPostDto,
  PublicReportPackage,
  StarkSignature,
  VoteDirection,
  WalletSignature,
} from "./types";

export interface SubmitReportRequest {
  reportId: string;
  organizationId: string;
  encryptedDigest: string;
  reportHash: string;
  authorPublicKey: string;
  authorSignature: StarkSignature;
  commitmentTransactionHash: string;
  envelope: CiphertextEnvelope;
}

export interface PublishReportRequest {
  publicPackage: PublicReportPackage;
  signature: StarkSignature;
}

export interface VoteRequest {
  walletAddress: string;
  direction: VoteDirection;
  intentId: string;
  signature: WalletSignature;
}

export interface TipRequest {
  payerWalletAddress: string;
  amount: string;
  transactionHash: string;
}

export interface ClaimRequest {
  challengeId: string;
  reportHash: string;
  authorPublicKey: string;
  signature: StarkSignature;
}

export interface PayoutRequest {
  claimToken: string;
  rewardAddress: string;
  transactionHash: string;
}

export interface FeedResponse {
  posts: PublicPostDto[];
}

export interface ApiErrorResponse {
  error: {
    code: string;
    message: string;
    details?: Record<string, string>;
  };
}
