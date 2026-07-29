import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
} from "node:crypto";
import {
  canonicalJson,
  sha256Hex,
  starkMessageHash,
  walletVoteTypedData,
} from "@/domain/canonical";
import { validateReleasedReportArtifact } from "@/domain/availability";
import { cidV1FromSha256Hex } from "@/domain/cid";
import { conflict, DomainError, malformed, notFound } from "@/domain/errors";
import { compareCodeUnits, rankPost, redditHot } from "@/domain/ranking";
import { verifyStarkSignature } from "@/domain/signatures";
import { hash, num } from "starknet";
import type {
  CiphertextEnvelope,
  DatabaseState,
  Organization,
  PostRecord,
  PublicOrganizationDto,
  PublicPostDto,
  PublicReportDto,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
  StarkSignature,
  TransferStatus,
  VoteDirection,
  WalletSignature,
} from "@/domain/types";
import type { CommitmentRuntimeConfig } from "@/contracts/canaryCommitment";
import type {
  ContentStore,
  ChainCommitmentVerifier,
  FinalizedSignalReader,
  PublicationAnchorVerifier,
  Strk20Reconciler,
  WalletVoteVerifier,
} from "./ports";
import { FileRepository } from "./file-repository";

const STARK_FIELD_PRIME = (1n << 251n) + 17n * (1n << 192n) + 1n;

type SignatureVerifier = (
  publicKey: string,
  messageHash: string,
  signature: StarkSignature,
) => boolean;

export type AvailabilityRuntimeConfig =
  | { mode: "demo"; publicationHelperAddress?: string }
  | { mode: "real"; publicationHelperAddress: string };

interface ServiceOptions {
  repository: FileRepository;
  contentStore: ContentStore;
  commitmentVerifier: ChainCommitmentVerifier;
  reconciler: Strk20Reconciler;
  walletVoteVerifier: WalletVoteVerifier;
  serverSecret: string;
  chainId: string;
  commitmentConfig: CommitmentRuntimeConfig;
  availabilityConfig: AvailabilityRuntimeConfig;
  publicationAnchorVerifier: PublicationAnchorVerifier;
  finalizedSignalReader: FinalizedSignalReader;
  now?: () => Date;
  signatureVerifier?: SignatureVerifier;
}

interface ClaimTokenPayload {
  version: 1;
  postId: string;
  reportId: string;
  challengeId: string;
  expiresAt: string;
}

export type FeedSort = "hot" | "new";

export const PUBLICATION_CLOCK_SKEW_MS = 5 * 60 * 1_000;

const feltForText = (value: string): string =>
  num.toHex(hash.starknetKeccak(value));

function sameFelt(left: string, right: string): boolean {
  try {
    return num.toBigInt(left) === num.toBigInt(right);
  } catch {
    return false;
  }
}

function duplicatePublication(): DomainError {
  return new DomainError(
    "DUPLICATE_REPORT_PUBLICATION",
    "The report already has a different immutable publication candidate",
    409,
  );
}

type PublicationAnchorVerification = Awaited<
  ReturnType<PublicationAnchorVerifier["verifyReportPublished"]>
>;

function publicationFailureKind(
  verification: PublicationAnchorVerification,
): "retryable" | "terminal" | undefined {
  if (verification.status !== "failed") return undefined;
  return verification.reason === "TRANSACTION_REVERTED" ||
    verification.reason === "TRANSACTION_REJECTED"
    ? "retryable"
    : "terminal";
}

function mergeArtifactReplication(
  current: PostRecord["releaseArtifactReplication"],
  incoming: NonNullable<PostRecord["releaseArtifactReplication"]>,
): NonNullable<PostRecord["releaseArtifactReplication"]> {
  if (current === "replicated" || incoming === "replicated") return "replicated";
  if (current === "failed" || incoming === "failed") return "failed";
  return "local";
}

function exactPublicationCandidate(
  post: PostRecord,
  input: {
    artifact: ReleasedReportArtifact;
    artifactSha256: string;
  },
  expectedCid: string,
): boolean {
  return Boolean(
    post.releaseArtifact &&
    post.releaseArtifactSha256 === input.artifactSha256 &&
    canonicalJson(post.releaseArtifact) === canonicalJson(input.artifact) &&
    post.id === input.artifact.postId &&
    post.reportId === input.artifact.reportId &&
    post.organizationId === input.artifact.organizationId &&
    post.publishedAt === input.artifact.publishedAt &&
    post.confirmationKind === input.artifact.confirmationKind &&
    post.releaseArtifactCid === expectedCid &&
    post.publicPackageCid === expectedCid
  );
}

function publicOrganization(organization: Organization): PublicOrganizationDto {
  return {
    id: organization.id,
    name: organization.name,
    slug: organization.slug,
    encryptionPublicKey: organization.encryptionPublicKey,
    rewardTokenAddress: organization.rewardTokenAddress,
    rewardTokenSymbol: organization.rewardTokenSymbol,
    minimumTip: organization.minimumTip,
  };
}

function publicReport(report: DatabaseState["reports"][number]): PublicReportDto {
  return {
    id: report.id,
    organizationId: report.organizationId,
    reportHash: report.reportHash,
    encryptedDigest: report.encryptedDigest,
    authorPublicKey: report.authorPublicKey,
    authorSignature: report.authorSignature,
    envelope: report.envelope,
    storageCid: report.storageCid,
    status: report.status,
    confirmationKind: report.confirmationKind,
    createdAt: report.createdAt,
    publishedAt: report.publishedAt,
    postId: report.postId,
  };
}

function confirmationError(status: TransferStatus, reason?: string): DomainError {
  if (status === "reconciliation_failed") {
    return new DomainError(
      "RECONCILIATION_FAILURE",
      "The organization could not reconcile this private transfer",
      422,
      reason ? { reason } : undefined,
    );
  }
  return new DomainError(
    "UNCONFIRMED_TRANSACTION",
    `The transaction is ${status.replaceAll("_", " ")}`,
    422,
    reason ? { reason } : undefined,
  );
}

export class CanaryService {
  private readonly now: () => Date;
  private readonly signatureVerifier: SignatureVerifier;
  private readonly tokenKey: Buffer;

  constructor(private readonly options: ServiceOptions) {
    if (options.serverSecret.length < 32) {
      throw new Error("CANARY_SERVER_SECRET must contain at least 32 characters");
    }
    this.now = options.now ?? (() => new Date());
    this.signatureVerifier = options.signatureVerifier ?? verifyStarkSignature;
    this.tokenKey = createHash("sha256").update(options.serverSecret).digest();
  }

  private requireActionablePost(state: DatabaseState, postId: string): PostRecord {
    const post = state.posts.find((candidate) => candidate.id === postId);
    const requiredStatus = this.options.availabilityConfig.mode === "demo"
      ? "demo"
      : "anchored";
    if (!post || post.publicationStatus !== requiredStatus) throw notFound("Post");
    return post;
  }

  async listOrganizations(): Promise<PublicOrganizationDto[]> {
    const state = await this.options.repository.read();
    return state.organizations.filter((organization) => organization.active).map(publicOrganization);
  }

  async submitReport(input: {
    reportId: string;
    organizationId: string;
    encryptedDigest: string;
    reportHash: string;
    authorPublicKey: string;
    authorSignature: StarkSignature;
    commitmentTransactionHash: string;
    envelope: CiphertextEnvelope;
  }): Promise<PublicReportDto> {
    const expectedDigest = sha256Hex(input.envelope);
    if (expectedDigest.toLowerCase() !== input.encryptedDigest.toLowerCase()) {
      throw new DomainError(
        "MALFORMED_INPUT",
        "encryptedDigest does not match the encrypted envelope",
        400,
      );
    }
    if (!this.signatureVerifier(input.authorPublicKey, input.reportHash, input.authorSignature)) {
      throw new DomainError(
        "SIGNATURE_FAILURE",
        "The authorship signature does not match the canonical report hash and author key",
        401,
      );
    }
    const state = await this.options.repository.read();
    const organization = state.organizations.find(
      (candidate) => candidate.id === input.organizationId && candidate.active,
    );
    if (!organization) throw notFound("Organization");

    const transactionAlreadyBound = state.reports.find(
      (report) => report.commitmentTransactionHash.toLowerCase() === input.commitmentTransactionHash.toLowerCase(),
    );
    if (transactionAlreadyBound && transactionAlreadyBound.id !== input.reportId) {
      throw conflict("commitment transaction hash is already bound to another report");
    }

    const existing = state.reports.find((report) => report.id === input.reportId);
    if (existing) {
      if (
        existing.organizationId !== input.organizationId ||
        existing.encryptedDigest.toLowerCase() !== input.encryptedDigest.toLowerCase() ||
        existing.reportHash.toLowerCase() !== input.reportHash.toLowerCase() ||
        existing.authorPublicKey.toLowerCase() !== input.authorPublicKey.toLowerCase() ||
        existing.authorSignature.r.toLowerCase() !== input.authorSignature.r.toLowerCase() ||
        existing.authorSignature.s.toLowerCase() !== input.authorSignature.s.toLowerCase()
      ) {
        throw conflict("reportId is already bound to a different commitment");
      }
      return publicReport(existing);
    }

    const { cid } = await this.options.contentStore.putEncryptedEnvelope(input.envelope);
    const verification = await this.options.commitmentVerifier.verify({
      ...this.options.commitmentConfig,
      organizationId: input.organizationId,
      reportId: input.reportId,
      reportHash: input.reportHash,
      encryptedDigest: input.encryptedDigest,
      authorPublicKey: input.authorPublicKey,
      storageCid: cid,
      transactionHash: input.commitmentTransactionHash,
    });
    if (verification.status === "failed") {
      throw new DomainError(
        "UNCONFIRMED_TRANSACTION",
        "The immutable report commitment could not be verified",
        422,
      );
    }

    return this.options.repository.transaction((draft) => {
      const duplicate = draft.reports.find((report) => report.id === input.reportId);
      if (duplicate) {
        if (
          duplicate.organizationId !== input.organizationId ||
          duplicate.encryptedDigest.toLowerCase() !== input.encryptedDigest.toLowerCase() ||
          duplicate.reportHash.toLowerCase() !== input.reportHash.toLowerCase() ||
          duplicate.authorPublicKey.toLowerCase() !== input.authorPublicKey.toLowerCase() ||
          duplicate.authorSignature.r.toLowerCase() !== input.authorSignature.r.toLowerCase() ||
          duplicate.authorSignature.s.toLowerCase() !== input.authorSignature.s.toLowerCase()
        ) {
          throw conflict("reportId is already bound to a different commitment");
        }
        return publicReport(duplicate);
      }
      const record: DatabaseState["reports"][number] = {
        id: input.reportId,
        organizationId: input.organizationId,
        reportHash: input.reportHash,
        encryptedDigest: input.encryptedDigest,
        authorPublicKey: input.authorPublicKey,
        authorSignature: input.authorSignature,
        envelope: input.envelope,
        storageCid: cid,
        commitmentTransactionHash: input.commitmentTransactionHash,
        confirmationKind: verification.kind,
        status: verification.status,
        createdAt: this.now().toISOString(),
      };
      draft.reports.push(record);
      return publicReport(record);
    });
  }

  async listReports(organizationId?: string): Promise<PublicReportDto[]> {
    const state = await this.options.repository.read();
    return state.reports
      .filter((report) => !organizationId || report.organizationId === organizationId)
      .sort((left, right) => compareCodeUnits(right.createdAt, left.createdAt) || compareCodeUnits(left.id, right.id))
      .map(publicReport);
  }

  async publishReport(input: {
    reportId: string;
    artifact: ReleasedReportArtifact;
    artifactSha256: string;
    publicationTransactionHash?: string;
  }): Promise<PublicPostDto> {
    const state = await this.options.repository.read();
    const report = state.reports.find((candidate) => candidate.id === input.reportId);
    if (!report) throw notFound("Report");
    if (report.status !== "confirmed" && report.status !== "demo_confirmed") {
      throw conflict("The confidential report is not confirmed");
    }

    const computedDigest = sha256Hex(input.artifact);
    if (computedDigest !== input.artifactSha256) {
      throw new DomainError(
        "MALFORMED_INPUT",
        "artifactSha256 does not match the exact released artifact",
        400,
      );
    }
    if (!validateReleasedReportArtifact(input.artifact, this.signatureVerifier)) {
      throw new DomainError(
        "SIGNATURE_FAILURE",
        "The released artifact or author release signature is invalid",
        401,
      );
    }
    if (
      input.artifact.reportId !== report.id ||
      input.artifact.organizationId !== report.organizationId ||
      !sameFelt(input.artifact.reportHash, report.reportHash) ||
      !sameFelt(input.artifact.authorPublicKey, report.authorPublicKey)
    ) {
      throw new DomainError(
        "MALFORMED_INPUT",
        "Released artifact does not match the committed report",
        400,
      );
    }
    const demoMode = this.options.availabilityConfig.mode === "demo";
    if (
      input.artifact.confirmationKind !== (demoMode ? "demo" : "chain") ||
      (demoMode && input.publicationTransactionHash !== undefined) ||
      (!demoMode && !input.publicationTransactionHash)
    ) {
      throw new DomainError(
        "MALFORMED_INPUT",
        "Publication confirmation fields do not match the availability mode",
        400,
      );
    }

    const publishedAt = Date.parse(input.artifact.publishedAt);
    const reportCreatedAt = Date.parse(report.createdAt);
    if (publishedAt < reportCreatedAt) {
      throw new DomainError(
        "MALFORMED_INPUT",
        "Publication timestamp cannot predate the confidential report",
        400,
      );
    }

    const expectedCid = cidV1FromSha256Hex(input.artifactSha256);
    const reservationNow = this.now().getTime();
    const reservation = await this.options.repository.transaction((draft) => {
      const current = draft.reports.find((candidate) => candidate.id === input.reportId);
      if (!current) throw notFound("Report");
      if (current.status !== "confirmed" && current.status !== "demo_confirmed") {
        throw conflict("The confidential report is not confirmed");
      }

      const occupied = draft.posts.filter((post) => post.id === input.artifact.postId);
      if (occupied.length > 1 || (occupied[0] && occupied[0].reportId !== current.id)) {
        throw duplicatePublication();
      }
      const existing = current.postId
        ? draft.posts.find((post) => post.id === current.postId)
        : occupied[0];
      if (current.postId && !existing) {
        throw new Error("Published report is missing its post");
      }
      if (existing) {
        if (!exactPublicationCandidate(existing, input, expectedCid)) {
          throw duplicatePublication();
        }
        if (!current.postId) {
          current.postId = existing.id;
          current.publishedAt = existing.publishedAt;
        }
        if (existing.publicationStatus !== "failed") {
          if (existing.anchorTransactionHash !== input.publicationTransactionHash) {
            throw duplicatePublication();
          }
          const anchorAccepted =
            existing.publicationStatus === "anchored" || existing.publicationStatus === "demo";
          const retryFailedReplication =
            anchorAccepted && existing.releaseArtifactReplication === "failed";
          return {
            complete: anchorAccepted && !retryFailedReplication,
            anchorAccepted,
            postId: existing.id,
          };
        }
        if (existing.publicationFailureKind !== "retryable") {
          if (existing.anchorTransactionHash !== input.publicationTransactionHash) {
            throw duplicatePublication();
          }
          return { complete: true, anchorAccepted: false, postId: existing.id };
        }
        existing.anchorTransactionHash = input.publicationTransactionHash;
        existing.publicationStatus = "pending";
        delete existing.publicationFailureKind;
        return { complete: false, anchorAccepted: false, postId: existing.id };
      }

      if (publishedAt > reservationNow + PUBLICATION_CLOCK_SKEW_MS) {
        throw new DomainError(
          "MALFORMED_INPUT",
          "Publication timestamp exceeds the allowed five-minute clock skew",
          400,
        );
      }
      const post: PostRecord = {
        id: input.artifact.postId,
        reportId: current.id,
        organizationId: current.organizationId,
        publicPackage: input.artifact.publicPackage,
        publicPackageCid: expectedCid,
        publishedAt: input.artifact.publishedAt,
        confirmationKind: input.artifact.confirmationKind,
        payoutState: "open",
        releaseArtifact: input.artifact,
        releaseArtifactCid: expectedCid,
        releaseArtifactSha256: input.artifactSha256,
        anchorTransactionHash: input.publicationTransactionHash,
        publicationStatus: "pending",
      };
      current.postId = post.id;
      current.publishedAt = post.publishedAt;
      draft.posts.push(post);
      return { complete: false, anchorAccepted: false, postId: post.id };
    });
    if (reservation.complete) return this.projectMutationPost(reservation.postId);

    const storedArtifact = await this.options.contentStore.putPublicArtifact(input.artifact);
    const { cid } = storedArtifact;
    if (cid !== expectedCid) {
      throw new Error("Public artifact store returned a CID that does not match the reserved digest");
    }
    const replication = storedArtifact.replication ?? "local";
    let publicationStatus: "pending" | "anchored" | "failed" | "demo" = "demo";
    let verification: PublicationAnchorVerification | undefined;
    if (this.options.availabilityConfig.mode === "real") {
      if (reservation.anchorAccepted) {
        publicationStatus = "anchored";
      } else {
        verification = await this.options.publicationAnchorVerifier.verifyReportPublished({
          transactionHash: input.publicationTransactionHash!,
          helperAddress: this.options.availabilityConfig.publicationHelperAddress,
          reportIdHash: feltForText(report.id),
          artifactSha256: input.artifactSha256,
          authorPublicKeyHash: feltForText(report.authorPublicKey),
        });
        publicationStatus = verification.status === "accepted"
          ? "anchored"
          : verification.status;
      }
    }

    const postId = await this.options.repository.transaction((draft) => {
      const current = draft.reports.find((candidate) => candidate.id === input.reportId);
      if (!current) throw notFound("Report");
      const post = current.postId
        ? draft.posts.find((candidate) => candidate.id === current.postId)
        : undefined;
      if (!post) throw new Error("Published report is missing its post");
      if (!exactPublicationCandidate(post, input, expectedCid)) {
        throw duplicatePublication();
      }
      post.releaseArtifactReplication = mergeArtifactReplication(
        post.releaseArtifactReplication,
        replication,
      );
      if (post.publicationStatus === "anchored" || post.publicationStatus === "demo") {
        return post.id;
      }
      if (post.anchorTransactionHash === input.publicationTransactionHash) {
        if (post.publicationStatus === "failed" && post.publicationFailureKind === "terminal") {
          return post.id;
        }
        post.publicationStatus = publicationStatus;
        if (verification?.status === "accepted") {
          post.anchorReportSequence = verification.reportSequence;
        }
        if (verification?.status === "failed") {
          post.publicationFailureKind = publicationFailureKind(verification);
        } else {
          delete post.publicationFailureKind;
        }
      }
      return post.id;
    });
    return this.projectMutationPost(postId);
  }

  async listFeed(sort: FeedSort = "hot"): Promise<PublicPostDto[]> {
    const state = await this.options.repository.read();
    const demoMode = this.options.availabilityConfig.mode === "demo";
    const finalized = demoMode ? null : await this.options.finalizedSignalReader.latest();
    const posts = state.posts
      .filter((post) => post.publicationStatus === (demoMode ? "demo" : "anchored"))
      .map((post) => demoMode
        ? this.toPublicPost(post, state)
        : this.toFinalizedPublicPost(post, finalized));
    return posts.sort((left, right) => {
      if (sort === "new") {
        return compareCodeUnits(right.publishedAt, left.publishedAt) ||
          compareCodeUnits(left.id, right.id);
      }
      return (
        right.hotScore - left.hotScore ||
        compareCodeUnits(right.publishedAt, left.publishedAt) ||
        compareCodeUnits(left.id, right.id)
      );
    });
  }

  async getPublicPost(postId: string): Promise<PublicPostDto> {
    const state = await this.options.repository.read();
    const post = state.posts.find((candidate) => candidate.id === postId);
    const demoMode = this.options.availabilityConfig.mode === "demo";
    if (!post || post.publicationStatus !== (demoMode ? "demo" : "anchored")) {
      throw notFound("Post");
    }
    if (demoMode) return this.toPublicPost(post, state);
    return this.toFinalizedPublicPost(
      post,
      await this.options.finalizedSignalReader.latest(),
    );
  }

  async vote(input: {
    postId: string;
    walletAddress: string;
    direction: VoteDirection;
    intentId: string;
    signature: WalletSignature;
  }) {
    const signature = [...input.signature];
    const walletAddress = this.normalizedWalletAddress(input.walletAddress);
    const state = await this.options.repository.read();
    this.requireActionablePost(state, input.postId);
    const typedData = walletVoteTypedData({
      postId: input.postId,
      direction: input.direction,
      intentId: input.intentId,
      chainId: this.options.chainId,
    });
    const verification = await this.options.walletVoteVerifier.verify({
      ...input,
      walletAddress,
      signature: [...signature],
      typedData: typedData as unknown as Record<string, unknown>,
    });
    if (!verification.valid) {
      throw new DomainError("SIGNATURE_FAILURE", "The vote intent signature is invalid", 401);
    }
    const intentHash = sha256Hex(typedData);
    const walletId = this.walletId(walletAddress);
    const publicProof = {
      voterAddress: walletAddress,
      intentId: input.intentId,
      signature,
      chainId: this.options.chainId,
    };

    const postId = await this.options.repository.transaction((draft) => {
      const currentPost = this.requireActionablePost(draft, input.postId);
      const existing = draft.votes.find(
        (vote) =>
          vote.postId === input.postId &&
          (vote.walletId === walletId ||
            this.sameNormalizedWalletAddress(vote.voterAddress, walletAddress)),
      );
      if (existing) {
        existing.walletId = walletId;
        existing.voterAddress = publicProof.voterAddress;
        existing.intentId = publicProof.intentId;
        existing.signature = publicProof.signature;
        existing.chainId = publicProof.chainId;
        if (existing.intentHash === intentHash) {
          return currentPost.id;
        }
        existing.direction = input.direction;
        existing.intentHash = intentHash;
        existing.updatedAt = this.now().toISOString();
      } else {
        draft.votes.push({
          postId: input.postId,
          walletId,
          direction: input.direction,
          intentHash,
          verificationKind: verification.kind,
          updatedAt: this.now().toISOString(),
          ...publicProof,
        });
      }
      return currentPost.id;
    });
    return {
      ...await this.projectMutationPost(postId),
      voteVerificationKind: verification.kind,
    };
  }

  async tip(input: {
    postId: string;
    payerWalletAddress: string;
    amount: string;
    transactionHash: string;
  }) {
    const walletId = this.walletId(this.normalizedWalletAddress(input.payerWalletAddress));
    const pending = await this.options.repository.transaction((draft) => {
      const post = this.requireActionablePost(draft, input.postId);
      if (post.payoutState === "closed") {
        throw new DomainError("TIPS_CLOSED", "Tips are closed after the first confirmed payout", 409);
      }
      if (post.payoutState === "pending") {
        throw conflict("A payout is currently being reconciled");
      }
      const existing = draft.tips.find(
        (tip) => tip.postId === input.postId && tip.transactionHash === input.transactionHash,
      );
      if (existing) return existing;
      const record: DatabaseState["tips"][number] = {
        id: randomUUID(),
        postId: input.postId,
        walletId,
        amount: input.amount,
        transactionHash: input.transactionHash,
        status: "pending",
        reconciled: false,
        confirmationKind: "chain",
        createdAt: this.now().toISOString(),
      };
      draft.tips.push(record);
      return record;
    });
    if (pending.status !== "pending") return this.publicTransfer(pending);

    let verification;
    try {
      const state = await this.options.repository.read();
      const post = this.requireActionablePost(state, input.postId);
      verification = await this.options.reconciler.reconcile({
        action: "tip",
        transactionHash: input.transactionHash,
        organizationId: post.organizationId,
        postId: post.id,
        tokenAmount: input.amount,
        payerWalletId: walletId,
      });
    } catch (error) {
      await this.markTip(input.postId, input.transactionHash, "reconciliation_failed", false, "chain");
      throw error;
    }

    const updated = await this.markTip(
      input.postId,
      input.transactionHash,
      verification.transactionStatus,
      verification.reconciled,
      verification.kind,
    );
    if (updated.status !== "confirmed" && updated.status !== "demo_confirmed") {
      throw confirmationError(updated.status, verification.reason);
    }
    if (updated.status === "confirmed" && !updated.reconciled) {
      throw new DomainError(
        "RECONCILIATION_FAILURE",
        "The transaction confirmed but organization reconciliation failed",
        422,
      );
    }
    return this.publicTransfer(updated);
  }

  async createChallenge(postId: string) {
    const state = await this.options.repository.read();
    const post = this.requireActionablePost(state, postId);
    const report = state.reports.find((candidate) => candidate.id === post.reportId);
    if (!report) throw notFound("Report");
    const createdAt = this.now();
    const expiresAt = new Date(createdAt.getTime() + 10 * 60 * 1000);
    const challengeId = randomUUID();
    const nonce = randomBytes(32).toString("hex");
    const payload = {
      action: "canary-claim",
      version: 1,
      chainId: this.options.chainId,
      organizationId: post.organizationId,
      reportId: report.id,
      postId: post.id,
      reportHash: report.reportHash,
      authorPublicKey: report.authorPublicKey,
      challengeId,
      nonce,
      expiresAt: expiresAt.toISOString(),
    } as const;
    const message = canonicalJson(payload);
    const messageHash = starkMessageHash(payload);
    await this.options.repository.transaction((draft) => {
      this.requireActionablePost(draft, postId);
      draft.challenges.push({
        id: challengeId,
        postId: post.id,
        reportId: report.id,
        organizationId: post.organizationId,
        reportHash: report.reportHash,
        authorPublicKey: report.authorPublicKey,
        chainId: this.options.chainId,
        nonce,
        message,
        messageHash,
        expiresAt: expiresAt.toISOString(),
        status: "active",
        createdAt: createdAt.toISOString(),
      });
    });
    return { id: challengeId, message, messageHash, expiresAt: expiresAt.toISOString() };
  }

  async cancelChallenge(challengeId: string): Promise<void> {
    await this.options.repository.transaction((draft) => {
      const challenge = draft.challenges.find((candidate) => candidate.id === challengeId);
      if (!challenge) throw notFound("Challenge");
      if (challenge.status === "consumed") {
        throw new DomainError("CHALLENGE_CONSUMED", "The challenge has already been consumed", 409);
      }
      challenge.status = "cancelled";
    });
  }

  async claim(input: {
    postId: string;
    challengeId: string;
    reportHash: string;
    authorPublicKey: string;
    signature: StarkSignature;
  }) {
    const state = await this.options.repository.read();
    this.requireActionablePost(state, input.postId);
    const challenge = state.challenges.find(
      (candidate) => candidate.id === input.challengeId && candidate.postId === input.postId,
    );
    if (!challenge) throw notFound("Challenge");
    if (challenge.status === "consumed") {
      throw new DomainError("CHALLENGE_CONSUMED", "The challenge has already been consumed", 409);
    }
    if (challenge.status === "cancelled") {
      throw conflict("The challenge was cancelled");
    }
    if (new Date(challenge.expiresAt).getTime() <= this.now().getTime()) {
      throw new DomainError("CHALLENGE_EXPIRED", "The challenge has expired", 410);
    }
    if (
      input.reportHash.toLowerCase() !== challenge.reportHash.toLowerCase() ||
      input.authorPublicKey.toLowerCase() !== challenge.authorPublicKey.toLowerCase()
    ) {
      throw new DomainError(
        "SIGNATURE_FAILURE",
        "The claim does not match the committed report and author key",
        401,
      );
    }
    if (!this.signatureVerifier(challenge.authorPublicKey, challenge.messageHash, input.signature)) {
      throw new DomainError("SIGNATURE_FAILURE", "The claim signature is invalid", 401);
    }

    await this.options.repository.transaction((draft) => {
      this.requireActionablePost(draft, input.postId);
      const current = draft.challenges.find((candidate) => candidate.id === input.challengeId);
      if (!current) throw notFound("Challenge");
      if (current.status === "consumed") {
        throw new DomainError("CHALLENGE_CONSUMED", "The challenge has already been consumed", 409);
      }
      if (current.status !== "active") throw conflict("The challenge is not active");
      if (new Date(current.expiresAt).getTime() <= this.now().getTime()) {
        throw new DomainError("CHALLENGE_EXPIRED", "The challenge has expired", 410);
      }
      current.status = "consumed";
      current.consumedAt = this.now().toISOString();
    });

    const claimToken = this.encryptClaimToken({
      version: 1,
      postId: input.postId,
      reportId: challenge.reportId,
      challengeId: challenge.id,
      expiresAt: new Date(this.now().getTime() + 10 * 60 * 1000).toISOString(),
    });
    const latest = await this.options.repository.read();
    const organization = latest.organizations.find(
      (candidate) => candidate.id === challenge.organizationId,
    );
    if (!organization) throw notFound("Organization");
    return {
      claimToken,
      expiresAt: this.decodeClaimToken(claimToken).expiresAt,
      payout: {
        tokenAddress: organization.rewardTokenAddress,
        tokenSymbol: organization.rewardTokenSymbol,
        amount: this.claimableAmount(input.postId, latest).toString(),
      },
    };
  }

  async payout(input: {
    postId: string;
    claimToken: string;
    rewardAddress: string;
    transactionHash: string;
  }) {
    this.requireActionablePost(await this.options.repository.read(), input.postId);
    const claim = this.decodeClaimToken(input.claimToken);
    if (claim.postId !== input.postId) throw conflict("Claim token is bound to another post");
    if (new Date(claim.expiresAt).getTime() <= this.now().getTime()) {
      throw new DomainError("CHALLENGE_EXPIRED", "The verified claim token has expired", 410);
    }
    const tokenFingerprint = this.secretHmac(input.claimToken);
    const reservation = await this.options.repository.transaction((draft) => {
      const post = this.requireActionablePost(draft, input.postId);
      if (post.payoutState === "closed") {
        const existing = draft.payouts.find((candidate) => candidate.id === post.payoutId);
        if (
          existing &&
          existing.transactionHash === input.transactionHash &&
          existing.claimTokenFingerprint === tokenFingerprint
        ) {
          return existing;
        }
        throw conflict("This post already has a confirmed final payout");
      }
      if (post.payoutState === "pending") {
        const existing = draft.payouts.find((candidate) => candidate.id === post.payoutId);
        if (
          existing &&
          existing.transactionHash === input.transactionHash &&
          existing.claimTokenFingerprint === tokenFingerprint
        ) {
          return existing;
        }
        throw conflict("Another payout is already in progress");
      }
      const amount = this.claimableAmount(post.id, draft);
      if (amount <= 0n) throw conflict("No reconciled claimable value is available");
      const now = this.now().toISOString();
      const payout: DatabaseState["payouts"][number] = {
        id: randomUUID(),
        postId: post.id,
        transactionHash: input.transactionHash,
        amount: amount.toString(),
        status: "pending",
        reconciled: false,
        confirmationKind: "chain",
        claimTokenFingerprint: tokenFingerprint,
        createdAt: now,
        updatedAt: now,
      };
      draft.payouts.push(payout);
      post.payoutState = "pending";
      post.payoutId = payout.id;
      return payout;
    });
    if (reservation.status !== "pending") return this.publicTransfer(reservation);

    let verification;
    try {
      const state = await this.options.repository.read();
      const post = this.requireActionablePost(state, input.postId);
      verification = await this.options.reconciler.reconcile({
        action: "payout",
        transactionHash: input.transactionHash,
        organizationId: post.organizationId,
        postId: post.id,
        tokenAmount: reservation.amount,
        destination: input.rewardAddress,
      });
    } catch (error) {
      await this.markPayout(reservation.id, "reconciliation_failed", false, "chain");
      throw error;
    }

    const updated = await this.markPayout(
      reservation.id,
      verification.transactionStatus,
      verification.reconciled,
      verification.kind,
    );
    if (updated.status !== "confirmed" || !updated.reconciled || updated.confirmationKind !== "chain") {
      throw confirmationError(
        updated.status === "confirmed" ? "reconciliation_failed" : updated.status,
        verification.reason,
      );
    }
    return this.publicTransfer(updated);
  }

  private toPublicPost(post: PostRecord, state: DatabaseState): PublicPostDto {
    const organization = state.organizations.find((candidate) => candidate.id === post.organizationId);
    if (!organization) throw new Error("Post organization is missing");
    const ranking = rankPost({
      postId: post.id,
      publishedAt: post.publishedAt,
      votes: state.votes,
      tips: state.tips,
      minimumTip: BigInt(organization.minimumTip),
    });
    const base = {
      id: post.id,
      reportId: post.reportId,
      organizationId: post.organizationId,
      publicPackage: post.publicPackage,
      publishedAt: post.publishedAt,
      confirmationKind: post.confirmationKind,
      upvotes: ranking.upvotes,
      downvotes: ranking.downvotes,
      netVotes: ranking.netVotes,
      supportScore: Math.round(ranking.supportScore),
      hotScore: ranking.hotScore,
      tipsOpen: post.payoutState !== "closed",
    };
    const publicationStatus = post.publicationStatus ??
      (this.options.availabilityConfig.mode === "demo" ? "demo" : "pending");
    if (publicationStatus === "demo") {
      if (!post.releaseArtifactCid) throw new Error("Demo post artifact CID is missing");
      return {
        ...base,
        publicationStatus,
        releasedArtifactCid: post.releaseArtifactCid,
        anchor: {
          replication: post.releaseArtifactReplication ?? "local",
          verification: "local-demo",
        },
      };
    }
    if (publicationStatus === "failed") {
      return {
        ...base,
        publicationStatus,
        publicationRetryable: post.publicationFailureKind === "retryable",
      };
    }
    if (publicationStatus === "anchored") {
      throw new Error("Anchored post cannot use the demo/live projection");
    }
    return { ...base, publicationStatus };
  }

  private async projectMutationPost(postId: string): Promise<PublicPostDto> {
    const state = await this.options.repository.read();
    const post = state.posts.find((candidate) => candidate.id === postId);
    if (!post) throw new Error("Publication mutation post is missing");
    if (this.options.availabilityConfig.mode === "demo") {
      return this.toPublicPost(post, state);
    }
    return this.toFinalizedPublicPost(
      post,
      await this.options.finalizedSignalReader.latest(),
    );
  }

  private toFinalizedPublicPost(
    post: PostRecord,
    finalized: SignedSignalBatchArtifact | null,
  ): PublicPostDto {
    const publicationStatus = post.publicationStatus ?? "pending";
    let insideFrontier = false;
    if (publicationStatus === "anchored") {
      if (
        post.anchorReportSequence === undefined ||
        !Number.isSafeInteger(post.anchorReportSequence) ||
        post.anchorReportSequence < 0
      ) {
        throw new Error("Anchored post report sequence is missing or invalid");
      }
      insideFrontier = finalized !== null &&
        post.anchorReportSequence < finalized.batch.reportCount;
      if (
        insideFrontier &&
        !finalized!.batch.tipAggregates.some((row) => row.postId === post.id)
      ) {
        throw new Error("Finalized signal batch is missing a report inside its frontier");
      }
    }
    const votes = insideFrontier
      ? finalized!.batch.votes.filter((vote) => vote.postId === post.id)
      : [];
    const upvotes = votes.filter((vote) => vote.direction === "up").length;
    const downvotes = votes.filter((vote) => vote.direction === "down").length;
    const netVotes = upvotes - downvotes;
    const aggregate = insideFrontier
      ? finalized!.batch.tipAggregates.find((row) => row.postId === post.id)
      : undefined;
    const tipBoost = aggregate?.tipBoost ?? 0;
    const supportScore = netVotes + tipBoost;
    const base = {
      id: post.id,
      reportId: post.reportId,
      organizationId: post.organizationId,
      publicPackage: post.publicPackage,
      publishedAt: post.publishedAt,
      confirmationKind: post.confirmationKind,
      upvotes,
      downvotes,
      netVotes,
      supportScore,
      hotScore: redditHot(supportScore, post.publishedAt),
      tipsOpen: aggregate?.tipsOpen ?? true,
    };
    if (publicationStatus === "anchored") {
      if (!post.releaseArtifactCid || !post.anchorTransactionHash) {
        throw new Error("Anchored post verification evidence is missing");
      }
      return {
        ...base,
        publicationStatus,
        releasedArtifactCid: post.releaseArtifactCid,
        anchor: {
          transactionHash: post.anchorTransactionHash,
          replication: post.releaseArtifactReplication ?? "local",
          verification: "anchored",
        },
      };
    }
    if (publicationStatus === "failed") {
      return {
        ...base,
        publicationStatus,
        publicationRetryable: post.publicationFailureKind === "retryable",
      };
    }
    if (publicationStatus === "demo") {
      throw new Error("Demo post cannot use the real finalized projection");
    }
    return { ...base, publicationStatus };
  }

  private walletId(walletAddress: string): string {
    return this.secretHmac(`wallet:${walletAddress.toLowerCase()}`);
  }

  private normalizedWalletAddress(walletAddress: string): string {
    if (!/^0[xX][0-9a-fA-F]+$/.test(walletAddress)) {
      throw malformed("walletAddress must be 0x-prefixed hexadecimal", "walletAddress");
    }
    const numeric = BigInt(walletAddress);
    if (numeric === 0n || numeric >= STARK_FIELD_PRIME) {
      throw malformed("walletAddress must be a nonzero Starknet field element", "walletAddress");
    }
    return `0x${numeric.toString(16)}`;
  }

  private sameNormalizedWalletAddress(
    stored: string | undefined,
    normalized: string,
  ): boolean {
    if (typeof stored !== "string" || !/^0[xX][0-9a-fA-F]+$/.test(stored)) return false;
    try {
      return BigInt(stored) === BigInt(normalized);
    } catch {
      return false;
    }
  }

  private secretHmac(value: string): string {
    return createHmac("sha256", this.options.serverSecret).update(value).digest("hex");
  }

  private claimableAmount(postId: string, state: DatabaseState): bigint {
    return state.tips.reduce((sum, tip) => {
      if (
        tip.postId === postId &&
        tip.status === "confirmed" &&
        tip.reconciled &&
        tip.confirmationKind === "chain"
      ) {
        return sum + BigInt(tip.amount);
      }
      return sum;
    }, 0n);
  }

  private publicTransfer(transfer: { id: string; status: TransferStatus; confirmationKind: "chain" | "demo" }) {
    return {
      id: transfer.id,
      status: transfer.status,
      confirmationKind: transfer.confirmationKind,
    };
  }

  private async markTip(
    postId: string,
    transactionHash: string,
    status: TransferStatus,
    reconciled: boolean,
    kind: "chain" | "demo",
  ) {
    return this.options.repository.transaction((draft) => {
      this.requireActionablePost(draft, postId);
      const tip = draft.tips.find(
        (candidate) => candidate.postId === postId && candidate.transactionHash === transactionHash,
      );
      if (!tip) throw notFound("Tip");
      tip.status = status;
      tip.reconciled = reconciled;
      tip.confirmationKind = kind;
      return tip;
    });
  }

  private async markPayout(
    payoutId: string,
    status: TransferStatus,
    reconciled: boolean,
    kind: "chain" | "demo",
  ) {
    return this.options.repository.transaction((draft) => {
      const payout = draft.payouts.find((candidate) => candidate.id === payoutId);
      if (!payout) throw notFound("Payout");
      const post = this.requireActionablePost(draft, payout.postId);
      payout.status = status;
      payout.reconciled = reconciled;
      payout.confirmationKind = kind;
      payout.updatedAt = this.now().toISOString();
      if (status === "confirmed" && reconciled && kind === "chain") {
        post.payoutState = "closed";
      } else {
        post.payoutState = "open";
        post.payoutId = undefined;
      }
      return payout;
    });
  }

  private encryptClaimToken(payload: ClaimTokenPayload): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.tokenKey, iv);
    const encrypted = Buffer.concat([
      cipher.update(canonicalJson(payload), "utf8"),
      cipher.final(),
    ]);
    return [iv, encrypted, cipher.getAuthTag()]
      .map((part) => part.toString("base64url"))
      .join(".");
  }

  private decodeClaimToken(token: string): ClaimTokenPayload {
    try {
      const [ivEncoded, encryptedEncoded, tagEncoded, extra] = token.split(".");
      if (!ivEncoded || !encryptedEncoded || !tagEncoded || extra) throw new Error("invalid token");
      const decipher = createDecipheriv(
        "aes-256-gcm",
        this.tokenKey,
        Buffer.from(ivEncoded, "base64url"),
      );
      decipher.setAuthTag(Buffer.from(tagEncoded, "base64url"));
      const plaintext = Buffer.concat([
        decipher.update(Buffer.from(encryptedEncoded, "base64url")),
        decipher.final(),
      ]).toString("utf8");
      const value = JSON.parse(plaintext) as ClaimTokenPayload;
      if (value.version !== 1 || !value.postId || !value.reportId || !value.challengeId || !value.expiresAt) {
        throw new Error("invalid token payload");
      }
      return value;
    } catch {
      throw new DomainError("SIGNATURE_FAILURE", "The verified claim token is invalid", 401);
    }
  }
}
