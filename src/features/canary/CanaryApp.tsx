"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { num } from "starknet";
import SelectWallet from "@/app/components/client/WalletHandle/SelectWallet";
import { useStoreWallet } from "@/app/components/Wallet/walletContext";
import {
  CANARY_COMMITMENT_AMOUNT_BASE_UNITS,
  CANARY_SEPOLIA_STRK20_LANE,
} from "@/contracts/canaryCommitment";
import {
  addrSTRK,
  canaryCommitmentHelperAddress,
  canaryExplorerBase,
  canaryIpfsGateway,
  canaryPublicationHelperAddress,
  canaryTipPoolAddress,
} from "@/utils/constants";
import { canaryApi, CanaryApiError, confirmsIrreversibleRelease, publicReportPayload } from "./api";
import {
  bytesToBase64,
  canonicalizeReport,
  createAuthorship,
  createConfidentialReportPackage,
  createLocalIdentity,
  decryptOrganizationEnvelope,
  downloadEvidence,
  downloadJson,
  encryptForOrganization,
  generateOrganizationEncryptionKeys,
  protectReceipt,
  readJsonFile,
  sha256CanonicalJson,
  signLocalChallenge,
  signPublicRelease,
  signVoteIntent,
  unlockReceipt,
  validateConfidentialReportPackage,
} from "./crypto";
import {
  createPublicationRetry,
  executePublicationRetry,
  transition,
  type FlowTransition,
  type PublicationRetry,
} from "./flow";
import type {
  Challenge,
  ConfirmedTransfer,
  EvidenceMetadata,
  EvidencePayload,
  FlowStep,
  Organization,
  ProtectedReceipt,
  PublicPost,
  ReceiptPayload,
  StoredReport,
  VerifiedClaim,
} from "./types";
import {
  amountToBaseUnits,
  readShieldedBalances,
  signVote,
  submitReportCommitment,
  submitReportPublication,
  submitStrk20Transfer,
  walletGate,
} from "@/features/wallet/strk20";
import styles from "./canary.module.css";
import { storeDemoReleasedArtifact } from "./demo-artifact-store";
import {
  clearPublicationRetry,
  describePendingRelease,
  discoverPublicationRecoveries,
  persistPublicationRetry,
  recordPublicationSubmission,
  retainPublicationRetry,
  resumeSubmittedPublicationRecoveries,
  restorePublicationRetry,
  type PendingReleaseSummary,
  type PublicationRecoveryBinding,
} from "./publication-recovery";
import {
  VerificationProvenance,
  VoteSigningDisclosure,
  voteAcceptedMessage,
  voteSignalLabel,
} from "./public-verification";

const DEMO_TOKEN = { symbol: "STRK", address: addrSTRK, decimals: 18 };
const MAX_EVIDENCE_FILE_BYTES = 64 * 1024;
const MAX_EVIDENCE_TOTAL_BYTES = 256 * 1024;

type ReaderSurface = "feed" | "post" | "submit" | "claim" | "desk";
type SubmissionStage = "recipient" | "report" | "confirm" | "receipt";

function surfaceForPath(pathname: string): ReaderSurface {
  if (pathname === "/submit") return "submit";
  if (pathname === "/claim") return "claim";
  if (pathname === "/desk") return "desk";
  if (pathname.startsWith("/post/")) return "post";
  return "feed";
}

function stageStep(stage: SubmissionStage): FlowStep {
  return stage === "recipient" ? "inbox" : stage === "receipt" ? "receipt" : "submit";
}

function nowIso() {
  return new Date().toISOString();
}

function randomId(prefix: string) {
  return `${prefix}-${crypto.randomUUID()}`;
}

function publicationPreflightError(message: string): Error & { code: "known_not_submitted" } {
  return Object.assign(new Error(message), { code: "known_not_submitted" as const });
}

function short(value: string, head = 7, tail = 5) {
  if (!value) return "—";
  return value.length <= head + tail + 1 ? value : `${value.slice(0, head)}…${value.slice(-tail)}`;
}

async function evidencePayloads(files: FileList | null): Promise<EvidencePayload[]> {
  const selected = Array.from(files ?? []);
  const total = selected.reduce((sum, file) => sum + file.size, 0);
  const oversized = selected.find((file) => file.size > MAX_EVIDENCE_FILE_BYTES);
  if (oversized) {
    throw new Error(`${oversized.name} exceeds the 64 KB per-evidence MVP limit.`);
  }
  if (total > MAX_EVIDENCE_TOTAL_BYTES) {
    throw new Error("Selected evidence exceeds the 256 KB total MVP limit.");
  }
  return Promise.all(selected.map(async (file) => ({
    name: file.name,
    type: file.type || "application/octet-stream",
    size: file.size,
    lastModified: file.lastModified,
    encoding: "base64" as const,
    contentBase64: bytesToBase64(new Uint8Array(await file.arrayBuffer())),
  })));
}

function normalizeWalletSignature(value: unknown): string[] {
  if (Array.isArray(value) && value.length >= 2) {
    return value.map((felt) => num.toHex(felt));
  }
  if (value && typeof value === "object" && "r" in value && "s" in value) {
    const signature = value as { r: string | bigint; s: string | bigint };
    return [num.toHex(signature.r), num.toHex(signature.s)];
  }
  throw new Error("Wallet returned an unsupported vote signature shape.");
}

function reportHeadline(body: string): string {
  const first = body.split(/[.\n]/).find((part) => part.trim())?.trim() ?? "Verified disclosure";
  return first.length > 92 ? `${first.slice(0, 89)}…` : first;
}

function claimStateFromError(error: unknown): "invalid" | "expired" | "consumed" {
  if (error instanceof CanaryApiError) {
    const code = error.code?.toLowerCase() ?? "";
    if (code.includes("expired")) return "expired";
    if (code.includes("consumed") || code.includes("used")) return "consumed";
  }
  const message = error instanceof Error ? error.message.toLowerCase() : "";
  if (message.includes("expired")) return "expired";
  if (message.includes("consumed") || message.includes("used")) return "consumed";
  return "invalid";
}

function submissionFailure(error: unknown): { outcome: "rejected" | "timed-out" | "failed"; message: string } {
  const message = error instanceof Error ? error.message : "Encrypted submission failed.";
  const normalized = message.toLowerCase();
  if (normalized.includes("reject") || normalized.includes("denied")) {
    return { outcome: "rejected", message: `Submission rejected. ${message}` };
  }
  if (normalized.includes("timeout") || normalized.includes("timed out")) {
    return { outcome: "timed-out", message: `Submission timed out. ${message}` };
  }
  return { outcome: "failed", message };
}

function extractTokenBalance(raw: any, tokenAddress: string): bigint | undefined {
  const value = raw?.value ?? raw;
  if (!Array.isArray(value)) return undefined;
  const target = num.toBigInt(tokenAddress);
  for (const item of value) {
    try {
      const token = item?.token ?? item?.token_address ?? item?.[0];
      if (num.toBigInt(token) !== target) continue;
      return num.toBigInt(item?.amount ?? item?.balance ?? item?.[1]);
    } catch {
      // Ignore malformed wallet rows and continue looking for the configured token.
    }
  }
  return 0n;
}

function formatUnits(value: bigint | undefined, decimals = 18) {
  if (value === undefined) return "Unavailable";
  const divisor = 10n ** BigInt(decimals);
  const whole = value / divisor;
  const fraction = (value % divisor).toString().padStart(decimals, "0").slice(0, 4).replace(/0+$/, "");
  return fraction ? `${whole}.${fraction}` : String(whole);
}

function Notice({ tone = "note", children }: { tone?: "note" | "danger" | "success" | "pending"; children: React.ReactNode }) {
  return <div className={`${styles.notice} ${styles[`notice_${tone}`]}`}>{children}</div>;
}

function PublicDemoHelperNotice() {
  return (
    <Notice tone="note">
      <b>Sepolia STRK20 commitment lane is configured.</b>{" "}
      Local Canary submissions remain local-only until a connected privacy wallet completes the flow. {" "}
      <a href={CANARY_SEPOLIA_STRK20_LANE.poolExplorerUrl} target="_blank" rel="noreferrer">View pool</a>{" · "}
      <a href={CANARY_SEPOLIA_STRK20_LANE.helperExplorerUrl} target="_blank" rel="noreferrer">view Canary helper</a>.
    </Notice>
  );
}

function SectionTitle({ kicker, title, deck, focusTarget = false }: { kicker: string; title: string; deck: string; focusTarget?: boolean }) {
  return (
    <header className={styles.sectionHeader}>
      <div className={styles.kicker}>{kicker}</div>
      <h1 id={focusTarget ? "submit-step-heading" : undefined} tabIndex={focusTarget ? -1 : undefined}>{title}</h1>
      <p>{deck}</p>
    </header>
  );
}

function StatusLine({ flow }: { flow: FlowTransition }) {
  if (!flow.message) return null;
  return (
    <div className={`${styles.statusLine} ${styles[`status_${flow.status}`]}`} aria-live="polite">
      <span aria-hidden>{flow.status === "pending" ? "···" : flow.status === "error" ? "!" : "✓"}</span>
      {flow.message}
    </div>
  );
}

export default function CanaryApp() {
  const pathname = usePathname();
  const router = useRouter();
  const searchParams = useSearchParams();
  const surface = surfaceForPath(pathname);
  const requestedFeedSort = searchParams.get("sort");
  const feedSort = requestedFeedSort === "new" ? "new" : "hot";
  const postPathId = surface === "post" ? pathname.slice("/post/".length) : "";
  const claimPostId = surface === "claim" ? searchParams.get("post") ?? "" : "";
  const requestedPostId = postPathId || claimPostId;
  const walletAccount = useStoreWallet((state) => state.myWalletAccount);
  const walletSpecs = useStoreWallet((state) => state.walletApiList);
  const walletChain = useStoreWallet((state) => state.chain);
  const walletAddress = useStoreWallet((state) => state.address);

  const [flow, setFlow] = useState<FlowTransition>({ step: "inbox", status: "idle", message: "" });
  const [mode, setMode] = useState<"service" | "demo">("service");
  const [booting, setBooting] = useState(true);
  const [bootMessage, setBootMessage] = useState("");
  const [postState, setPostState] = useState<"idle" | "loading" | "ready" | "not-found" | "error">("idle");
  const [submitStage, setSubmitStage] = useState<SubmissionStage>("recipient");
  const [submitOutcome, setSubmitOutcome] = useState<"idle" | "pending" | "rejected" | "timed-out" | "failed" | "confirmed">("idle");
  const feedRequestId = useRef(0);
  const postRequestId = useRef(0);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [selectedOrganizationId, setSelectedOrganizationId] = useState("");
  const [demoPrivateKey, setDemoPrivateKey] = useState<JsonWebKey | null>(null);
  const [useOnchainDemoCommitment, setUseOnchainDemoCommitment] = useState(false);

  const [reportBody, setReportBody] = useState("");
  const [evidence, setEvidence] = useState<EvidencePayload[]>([]);
  const [receiptPassword, setReceiptPassword] = useState("");
  const [requestedPublicRelease, setRequestedPublicRelease] = useState(true);
  const [storedReport, setStoredReport] = useState<StoredReport | null>(null);
  const [protectedReceipt, setProtectedReceipt] = useState<ProtectedReceipt | null>(null);
  const [receiptPayload, setReceiptPayload] = useState<ReceiptPayload | null>(null);
  const [receiptDownloaded, setReceiptDownloaded] = useState(false);
  const [receiptConfirmed, setReceiptConfirmed] = useState(false);
  const [releaseText, setReleaseText] = useState("");
  const [releaseChecked, setReleaseChecked] = useState(false);
  const [publicationRetry, setPublicationRetry] = useState<PublicationRetry | null>(null);
  const [pendingReleases, setPendingReleases] = useState<PendingReleaseSummary[]>([]);

  const [reviewReports, setReviewReports] = useState<StoredReport[]>([]);
  const [reviewKey, setReviewKey] = useState<JsonWebKey | null>(null);
  const [decryptedDraft, setDecryptedDraft] = useState<{
    body: string;
    evidence: EvidencePayload[];
    reportHash: string;
    authorPublicKey: string;
  } | null>(null);
  const [commitmentHash, setCommitmentHash] = useState("");

  const [posts, setPosts] = useState<PublicPost[]>([]);
  const [activePostId, setActivePostId] = useState("");
  const [voteState, setVoteState] = useState<"idle" | "pending" | "success" | "duplicate" | "error">("idle");
  const [tipAmount, setTipAmount] = useState("1");
  const [tipState, setTipState] = useState<"idle" | "approval" | "confirming" | "reconciling" | "success" | "error">("idle");
  const [tipMessage, setTipMessage] = useState("");

  const [claimReceipt, setClaimReceipt] = useState<ProtectedReceipt | null>(null);
  const [claimPassword, setClaimPassword] = useState("");
  const [unlockedClaim, setUnlockedClaim] = useState<ReceiptPayload | null>(null);
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [claimStatus, setClaimStatus] = useState<"idle" | "invalid" | "expired" | "consumed" | "verified" | "success">("idle");
  const [claimMessage, setClaimMessage] = useState("");
  const [voterIdentity, setVoterIdentity] = useState<{ secret: string; publicKey: string } | null>(null);
  const [lastVoteIntent, setLastVoteIntent] = useState("");
  const [lastVoteDirection, setLastVoteDirection] = useState<"up" | "down">("up");
  const [rewardAddress, setRewardAddress] = useState("");
  const [verifiedClaim, setVerifiedClaim] = useState<VerifiedClaim | null>(null);
  const [balanceBefore, setBalanceBefore] = useState<bigint | undefined>();

  const [payoutApproved, setPayoutApproved] = useState(false);
  const [payoutState, setPayoutState] = useState<"idle" | "approval" | "confirming" | "reconciling" | "success" | "error">("idle");
  const [payoutMessage, setPayoutMessage] = useState("");
  const [confirmedTransfer, setConfirmedTransfer] = useState<ConfirmedTransfer | null>(null);
  const [balanceAfter, setBalanceAfter] = useState<bigint | undefined>();
  const [balanceState, setBalanceState] = useState<"idle" | "pending" | "success" | "error">("idle");

  const selectedOrganization = organizations.find((org) => org.id === selectedOrganizationId) ?? organizations[0];
  const activePost = posts.find((post) => post.id === activePostId);
  const walletReadiness = walletGate({ account: walletAccount, specs: walletSpecs, chain: walletChain });

  useEffect(() => {
    let active = true;
    async function boot() {
      try {
        const keys = await generateOrganizationEncryptionKeys();
        if (!active) return;
        setDemoPrivateKey(keys.privateKey);
        const demoOrganization: Organization = {
          id: "canary-demo-org",
          slug: "press-watch",
          name: "Press Watch Desk",
          description: "Independent newsroom receiving evidence about suppressed public-interest disclosures.",
          reportEncryptionPublicKey: keys.publicKey,
          supportedToken: DEMO_TOKEN,
          rewardPolicy: "Verified authors may receive up to 25 STRK after editorial review. Rewards are discretionary, never payment for publication.",
          encryptionFingerprint: "LOCAL-DEMO-KEY",
        };
        try {
          const response = await canaryApi.organizations();
          if (!active) return;
          if (response.mode === "demo") {
            setOrganizations([demoOrganization]);
            setSelectedOrganizationId(demoOrganization.id);
            setMode("demo");
            setBootMessage("Local demo mode is active; no simulated chain action is presented as real.");
          } else {
            let recoveryMessage = "";
            try {
              const recovered = await resumeSubmittedPublicationRecoveries(
                window.localStorage,
                (reportId, payload) => canaryApi.publishReport(reportId, payload),
              );
              if (!active) return;
              const recoveredPosts = recovered
                .filter((post) => post.publicationStatus === "anchored")
                .map((post) => ({
                  ...post,
                  token: response.organizations.find(
                    (organization) => organization.id === post.organizationId,
                  )?.supportedToken ?? post.token,
                }));
              if (recoveredPosts.length) {
                setPosts((current) => [
                  ...recoveredPosts,
                  ...current.filter((post) =>
                    !recoveredPosts.some((recoveredPost) => recoveredPost.id === post.id)),
                ]);
                recoveryMessage = "Recovered the exact submitted publication without another wallet request.";
              } else if (recovered.length) {
                recoveryMessage = "A submitted publication was rechecked and remains pending or failed closed.";
              }
            } catch (error) {
              recoveryMessage = error instanceof Error
                ? `Publication recovery requires attention: ${error.message}`
                : "Publication recovery failed closed.";
            }
            if (!active) return;
            if (response.organizations?.length) {
              setOrganizations(response.organizations);
              setSelectedOrganizationId(response.organizations[0].id);
              setMode("service");
              if (recoveryMessage) setBootMessage(recoveryMessage);
            } else {
              setOrganizations([demoOrganization]);
              setSelectedOrganizationId(demoOrganization.id);
              setMode("demo");
              setBootMessage([
                recoveryMessage,
                "The service returned no active inboxes. Local demo mode is active.",
              ].filter(Boolean).join(" "));
            }
          }
        } catch {
          if (!active) return;
          setOrganizations([demoOrganization]);
          setSelectedOrganizationId(demoOrganization.id);
          setMode("demo");
          setBootMessage("Service unavailable. Local demo mode is active; no simulated chain action is presented as real.");
        }
      } catch (error) {
        if (active) setBootMessage(error instanceof Error ? error.message : "Browser cryptography is unavailable.");
      } finally {
        if (active) {
          setBooting(false);
          void refreshPendingReleases();
        }
      }
    }
    void boot();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (surface !== "feed") return;
    if (requestedFeedSort && requestedFeedSort !== "hot" && requestedFeedSort !== "new") {
      router.replace("/");
      return;
    }
    if (!booting) void refreshFeed(feedSort);
  }, [booting, feedSort, requestedFeedSort, router, surface]);

  useEffect(() => {
    if (!requestedPostId) return;
    void loadPost(requestedPostId);
  }, [requestedPostId]);

  const hasUnsubmittedDraft = surface === "submit" && !storedReport && Boolean(
    reportBody.trim() || evidence.length || receiptPassword,
  );

  useEffect(() => {
    if (!hasUnsubmittedDraft) return;
    const warnBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", warnBeforeUnload);
    return () => window.removeEventListener("beforeunload", warnBeforeUnload);
  }, [hasUnsubmittedDraft]);

  useEffect(() => {
    if (surface !== "submit") return;
    const heading = document.getElementById("submit-step-heading");
    heading?.focus();
  }, [submitStage, surface]);

  function setSubmissionStep(stage: SubmissionStage) {
    setSubmitStage(stage);
    setFlow((current) => transition(current, { type: "navigate", step: stageStep(stage) }));
  }

  function discardUnsubmittedDraft() {
    setReportBody("");
    setEvidence([]);
    setReceiptPassword("");
    setRequestedPublicRelease(true);
    setSubmitOutcome("idle");
    setSubmissionStep("recipient");
  }

  function confirmDraftDiscard() {
    if (!hasUnsubmittedDraft) return true;
    const confirmed = window.confirm("Leave this confidential draft? Its narrative, evidence, and receipt password exist only in this browser memory and will be lost.");
    if (confirmed) discardUnsubmittedDraft();
    return confirmed;
  }

  const navigate = (step: FlowStep) => {
    if (step === "inbox") return setSubmissionStep("recipient");
    if (step === "submit") return setSubmissionStep("report");
    if (step === "receipt") return setSubmissionStep("receipt");
    if (step === "feed") return router.push("/");
    if (step === "post") return router.push(activePost ? `/post/${encodeURIComponent(activePost.id)}` : "/");
    if (step === "claim") return router.push(activePost ? `/claim?post=${encodeURIComponent(activePost.id)}` : "/claim");
    return router.push("/desk");
  };

  function withOrganizationToken(post: PublicPost): PublicPost {
    return {
      ...post,
      token: organizations.find((organization) => organization.id === post.organizationId)?.supportedToken ?? post.token,
    };
  }

  async function selectEvidence(files: FileList | null) {
    try {
      setEvidence(await evidencePayloads(files));
      setFlow((current) => ({ ...current, status: "idle", message: "" }));
    } catch (error) {
      setEvidence([]);
      setFlow((current) => transition(current, {
        type: "fail",
        message: error instanceof Error ? error.message : "Evidence could not be read.",
      }));
    }
  }

  async function submitEncryptedReport() {
    if (!selectedOrganization) return;
    if (reportBody.trim().length < 80) {
      setFlow((current) => transition(current, { type: "fail", message: "Add enough detail for the review desk (at least 80 characters)." }));
      return;
    }
    try {
      setPublicationRetry(null);
      setSubmitOutcome("pending");
      setFlow((current) => transition(current, { type: "start", message: "Canonicalizing report and creating a one-report authorship key…" }));
      const canonical = canonicalizeReport({
        organizationId: selectedOrganization.id,
        body: reportBody,
        evidence,
      });
      const authorship = createAuthorship(canonical);
      const confidentialPackage = createConfidentialReportPackage(canonical, authorship);
      setFlow((current) => transition(current, { type: "start", message: "Encrypting the signed report package and bounded evidence bytes in this browser…" }));
      const ciphertextEnvelope = await encryptForOrganization(
        JSON.stringify(confidentialPackage),
        selectedOrganization.reportEncryptionPublicKey,
      );
      const encryptedDigest = await sha256CanonicalJson(ciphertextEnvelope);
      const reportHash = authorship.canonicalReportHash;
      const draftReport: StoredReport = {
        id: randomId(mode === "demo" ? "demo-report" : "report"),
        organizationId: selectedOrganization.id,
        coordinates: randomId("box"),
        createdAt: nowIso(),
        status: "submitted",
        ciphertextEnvelope,
        reportHash,
        encryptedDigest,
        canonicalReportHash: authorship.canonicalReportHash,
        authorPublicKey: authorship.authorPublicKey,
        signature: authorship.signature,
      };
      const requiresOnchainCommitment = mode === "service" || useOnchainDemoCommitment;
      let confirmedCommitmentHash = "";
      if (requiresOnchainCommitment) {
        if (!walletAccount || !walletAddress) {
          throw new Error("Connect a Wallet API 0.10+ account before an on-chain commitment.");
        }
        if (!canaryCommitmentHelperAddress) {
          throw new Error("Report commitment helper is not configured. Ciphertext was not posted.");
        }
        setFlow((current) => transition(current, { type: "start", message: "Approve the private STRK20 report commitment in your wallet…" }));
        confirmedCommitmentHash = await submitReportCommitment({
          account: walletAccount,
          specs: walletSpecs,
          chain: walletChain,
          token: selectedOrganization.supportedToken.address,
          recipient: walletAddress,
          helper: canaryCommitmentHelperAddress,
          organizationId: selectedOrganization.id,
          reportId: draftReport.id,
          encryptedDigest,
          reportHash,
          authorPublicKey: authorship.authorPublicKey,
          onSubmitted: (transactionHash) => {
            setCommitmentHash(transactionHash);
            setFlow((current) => transition(current, { type: "start", message: "Commitment submitted; waiting for Starknet confirmation before posting ciphertext…" }));
          },
        });
        setCommitmentHash(confirmedCommitmentHash);
      }
      setFlow((current) => transition(current, {
        type: "start",
        message: mode === "demo"
          ? requiresOnchainCommitment
            ? "Sepolia commitment confirmed. Saving ciphertext only to the labeled local demo desk…"
            : "Saving encrypted report to the labeled local demo desk…"
          : "Commitment confirmed. Submitting ciphertext and exact transaction hash…",
      }));
      const savedFromService =
        mode === "demo"
          ? draftReport
          : (
              await canaryApi.submitReport(
                publicReportPayload({
                  reportId: draftReport.id,
                  organizationId: selectedOrganization.id,
                  reportHash,
                  encryptedDigest,
                  authorPublicKey: authorship.authorPublicKey,
                  authorSignature: authorship.signature,
                  commitmentTransactionHash: confirmedCommitmentHash,
                  envelope: ciphertextEnvelope,
                }),
              )
            ).report;
      const saved: StoredReport = {
        ...draftReport,
        ...savedFromService,
        canonicalReportHash: authorship.canonicalReportHash,
        authorPublicKey: authorship.authorPublicKey,
        signature: authorship.signature,
        ciphertextEnvelope,
      };
      const receipt: ReceiptPayload = {
        type: "canary-receipt-payload",
        version: 1,
        reportId: saved.id,
        organizationId: saved.organizationId,
        coordinates: saved.coordinates,
        reportHash,
        encryptedDigest,
        canonicalReportHash: authorship.canonicalReportHash,
        authorPublicKey: authorship.authorPublicKey,
        signature: authorship.signature,
        authorSecret: authorship.authorSecret,
        createdAt: saved.createdAt,
      };
      const protectedValue = await protectReceipt(receipt, receiptPassword);
      setStoredReport(saved);
      setReviewReports((current) => [saved, ...current.filter((report) => report.id !== saved.id)]);
      setReceiptPayload(receipt);
      setProtectedReceipt(protectedValue);
      setReceiptPassword("");
      setFlow((current) => transition(current, {
        type: "succeed",
        step: "receipt",
        message: mode === "demo"
          ? requiresOnchainCommitment
            ? "Sepolia commitment confirmed; ciphertext remains in the labeled local demo. Save the protected receipt now."
            : "Local demo ciphertext saved; this is not an organization or chain confirmation. Save the protected receipt now."
          : "Commitment and confidential API submission confirmed. Save the protected receipt now.",
      }));
      setSubmitStage("receipt");
      setSubmitOutcome("confirmed");
    } catch (error) {
      const failure = submissionFailure(error);
      setSubmitOutcome(failure.outcome);
      setFlow((current) => transition(current, { type: "fail", message: failure.message }));
    }
  }

  function saveReceipt() {
    if (!protectedReceipt || !storedReport) return;
    downloadJson(`canary-receipt-${storedReport.id}.json`, protectedReceipt);
    setReceiptDownloaded(true);
  }

  async function publishDisclosure() {
    if (!storedReport || !receiptPayload || !selectedOrganization) return;
    if (!confirmsIrreversibleRelease(releaseText, releaseChecked)) {
      setFlow((current) => transition(current, { type: "fail", message: "Check the irreversible-release box and type PUBLISH exactly." }));
      return;
    }
    try {
      const recoveryBinding: PublicationRecoveryBinding = {
        reportId: storedReport.id,
        organizationId: storedReport.organizationId,
        reportHash: storedReport.reportHash,
        authorPublicKey: storedReport.authorPublicKey,
        confirmationKind: mode === "demo" ? "demo" : "chain",
      };
      const publicPackage = {
        title: reportHeadline(reportBody),
        summary: reportBody.slice(0, 320),
        body: reportBody,
        evidence: evidence.map((item) => ({ label: item.name, content: JSON.stringify(item) })),
      };
      let retry = publicationRetry ?? await restorePublicationRetry(
        recoveryBinding,
        window.localStorage,
      );
      if (!retry) {
        setFlow((current) => transition(current, { type: "start", message: "Signing the irreversible public release locally with the report authorship key…" }));
        const release = await signPublicRelease(receiptPayload, publicPackage);
        retry = await createPublicationRetry({
          reportId: storedReport.id,
          organizationId: storedReport.organizationId,
          reportHash: storedReport.reportHash,
          authorPublicKey: storedReport.authorPublicKey,
          releaseSignature: release.signature,
          confirmationKind: mode === "demo" ? "demo" : "chain",
          publicPackage,
        });
        await persistPublicationRetry(recoveryBinding, retry, window.localStorage);
        setPublicationRetry(retry);
      }

      const result = await executePublicationRetry(retry, {
        anchor: async (candidate) => {
          if (!walletAccount || !walletAddress) {
            throw publicationPreflightError(
              "Connect a Wallet API 0.10+ account before publishing on-chain.",
            );
          }
          if (!canaryPublicationHelperAddress) {
            throw publicationPreflightError("Publication helper is not configured.");
          }
          setFlow((current) => transition(current, {
            type: "start",
            message: "Approve the immutable released-artifact anchor in your wallet…",
          }));
          return submitReportPublication({
            account: walletAccount,
            specs: walletSpecs,
            chain: walletChain,
            token: selectedOrganization.supportedToken.address,
            amount: CANARY_COMMITMENT_AMOUNT_BASE_UNITS,
            recipient: walletAddress,
            helper: canaryPublicationHelperAddress,
            reportId: candidate.artifact.reportId,
            releasedArtifactSha256: candidate.artifactSha256,
            authorPublicKey: candidate.artifact.authorPublicKey,
            onSubmitted: async (transactionHash) => {
              const submitted = await recordPublicationSubmission(
                recoveryBinding,
                candidate,
                transactionHash,
                window.localStorage,
              );
              setPublicationRetry(submitted);
              setFlow((current) => transition(current, {
                type: "start",
                message: "Publication submitted and recovery saved; waiting for Starknet confirmation…",
              }));
            },
            onChainRecovery: () => {
              setFlow((current) => transition(current, {
                type: "start",
                message: "The wallet response ended without a transaction hash. Watching Starknet for your anchor for up to 10 minutes before treating the outcome as unknown — keep this tab open.",
              }));
            },
          });
        },
        publish: async (payload) => {
          if (mode !== "demo") {
            return canaryApi.publishReport(storedReport.id, payload);
          }
          const storedArtifact = await storeDemoReleasedArtifact(payload, window.localStorage);
          return {
            id: payload.artifact.postId,
            reportId: payload.artifact.reportId,
            organizationId: payload.artifact.organizationId,
            headline: payload.artifact.publicPackage.title,
            disclosure: payload.artifact.publicPackage.body,
            evidence,
            publishedAt: payload.artifact.publishedAt,
            upvotes: 0,
            downvotes: 0,
            supportScore: 0,
            hotRank: Date.parse(payload.artifact.publishedAt),
            token: selectedOrganization.supportedToken,
            publicationStatus: "demo" as const,
            releasedArtifactCid: storedArtifact.cid,
            anchor: {
              replication: storedArtifact.replication,
              verification: "local-demo" as const,
            },
          };
        },
      });
      if (!result.ok) {
        await retainPublicationRetry(
          recoveryBinding,
          result.retry,
          window.localStorage,
          setPublicationRetry,
        );
        throw result.error;
      }
      const post = result.value;
      if (post.publicationStatus === "anchored" || post.publicationStatus === "demo") {
        clearPublicationRetry(storedReport.id, window.localStorage);
        setPublicationRetry(null);
      } else {
        await retainPublicationRetry(
          recoveryBinding,
          result.retry,
          window.localStorage,
          setPublicationRetry,
        );
      }
      if (post.publicationStatus === "pending") {
        setFlow((current) => transition(current, {
          type: "succeed",
          message: "Publication anchor is pending. Retry to recheck this same transaction; no second wallet request will be made.",
        }));
        return;
      }
      if (post.publicationStatus === "failed") {
        setFlow((current) => transition(current, {
          type: "fail",
          message: post.publicationRetryable
            ? "The publication transaction was rejected or reverted. Retry will reuse the same artifact and request a new transaction."
            : "The accepted transaction is not a canonical publication anchor. It cannot be replaced; reconcile the configured helper and receipt.",
        }));
        return;
      }
      setStoredReport({ ...storedReport, status: "published" });
      setPosts((current) => [post, ...current.filter((item) => item.id !== post.id)]);
      setActivePostId(post.id);
      setFlow((current) => transition(current, { type: "succeed", step: "feed", message: mode === "demo" ? "Local demo release stored in this browser; it is not chain-verifiable or publicly replicated." : "Public release event verified. The disclosure is now irreversible." }));
    } catch (error) {
      setFlow((current) => transition(current, { type: "fail", message: error instanceof Error ? error.message : "Public release failed." }));
    } finally {
      void refreshPendingReleases();
    }
  }

  async function refreshPendingReleases() {
    try {
      const recoveries = await discoverPublicationRecoveries(window.localStorage);
      setPendingReleases(recoveries.map((recovery) => describePendingRelease(recovery.retry)));
    } catch {
      // A malformed recovery store is surfaced by the boot and publish flows.
    }
  }

  async function refreshReports() {
    if (mode === "demo") {
      if (!reviewReports.length) setFlow((current) => transition(current, { type: "fail", message: "No ciphertext has arrived in the local desk yet." }));
      return;
    }
    try {
      setFlow((current) => transition(current, { type: "start", message: "Discovering report ciphertexts…" }));
      const response = await canaryApi.reports();
      setReviewReports(response.reports ?? []);
      setFlow((current) => transition(current, { type: "succeed", message: `${response.reports?.length ?? 0} ciphertext envelope(s) discovered.` }));
    } catch (error) {
      setFlow((current) => transition(current, { type: "fail", message: error instanceof Error ? error.message : "Could not discover ciphertexts." }));
    }
  }

  async function importReviewKey(file: File | undefined) {
    if (!file) return;
    try {
      const key = await readJsonFile<JsonWebKey>(file);
      if (!key.d || key.kty !== "RSA") throw new Error("Choose an RSA private JWK for this inbox.");
      setReviewKey(key);
      setDecryptedDraft(null);
      setFlow((current) => transition(current, { type: "succeed", message: "Private key imported into browser memory only." }));
    } catch (error) {
      setFlow((current) => transition(current, { type: "fail", message: error instanceof Error ? error.message : "Private key import failed." }));
    }
  }

  async function decryptSelectedReport(report: StoredReport) {
    if (!reviewKey) return;
    try {
      setFlow((current) => transition(current, { type: "start", message: "Decrypting locally; plaintext is not being sent to the service…" }));
      const canonical = await decryptOrganizationEnvelope(report.ciphertextEnvelope, reviewKey);
      const reportPackage = validateConfidentialReportPackage(canonical, {
        reportHash: report.reportHash,
        authorPublicKey: report.authorPublicKey || undefined,
        authorSignature: report.signature.r && report.signature.s ? report.signature : undefined,
      });
      const parsed = JSON.parse(reportPackage.canonicalReport) as { body: string; evidence: EvidencePayload[] };
      setDecryptedDraft({
        body: parsed.body,
        evidence: parsed.evidence ?? [],
        reportHash: reportPackage.reportHash,
        authorPublicKey: reportPackage.authorPublicKey,
      });
      setFlow((current) => transition(current, { type: "succeed", message: "Local decryption succeeded. No server plaintext persistence was requested." }));
    } catch {
      setDecryptedDraft(null);
      setFlow((current) => transition(current, { type: "fail", message: "Decryption failed. This key does not match the selected ciphertext, or the envelope was modified." }));
    }
  }

  async function refreshFeed(sort: "hot" | "new") {
    if (mode === "demo") return;
    const requestId = ++feedRequestId.current;
    try {
      setFlow((current) => transition(current, { type: "start", message: `Loading the ${sort === "new" ? "newest" : "Hot-ranked"} public ledger…` }));
      const response = await canaryApi.feed(sort);
      if (requestId !== feedRequestId.current) return;
      setPosts((response.posts ?? []).map(withOrganizationToken));
      setFlow((current) => transition(current, { type: "succeed", message: "Public feed refreshed." }));
    } catch (error) {
      if (requestId !== feedRequestId.current) return;
      setFlow((current) => transition(current, { type: "fail", message: error instanceof Error ? error.message : "Public feed unavailable." }));
    }
  }

  async function loadPost(postId: string) {
    if (mode === "demo") return;
    const requestId = ++postRequestId.current;
    setActivePostId("");
    setPostState("loading");
    try {
      const withToken = withOrganizationToken(await canaryApi.post(postId));
      if (requestId !== postRequestId.current) return;
      setPosts((current) => [withToken, ...current.filter((candidate) => candidate.id !== withToken.id)]);
      setActivePostId(withToken.id);
      setPostState("ready");
    } catch {
      if (requestId !== postRequestId.current) return;
      setActivePostId("");
      setPostState("not-found");
    }
  }

  async function submitVote(postId: string, direction: "up" | "down", duplicate = false) {
    const post = posts.find((candidate) => candidate.id === postId);
    if (!post) return;
    setActivePostId(postId);
    setVoteState("pending");
    try {
      if (mode === "demo") {
        const identity = voterIdentity ?? createLocalIdentity();
        if (!voterIdentity) setVoterIdentity(identity);
        const intentId = duplicate && lastVoteIntent ? lastVoteIntent : crypto.randomUUID();
        signVoteIntent(identity, { postId: post.id, direction, intentId });
        if (duplicate || voteState === "success") {
          setVoteState("duplicate");
          return;
        }
        const updated = {
          ...post,
          upvotes: post.upvotes + (direction === "up" ? 1 : 0),
          downvotes: post.downvotes + (direction === "down" ? 1 : 0),
        };
        setPosts((current) => current.map((post) => (post.id === updated.id ? updated : post)));
        setLastVoteIntent(intentId);
        setLastVoteDirection(direction);
        setVoteState("success");
        return;
      }
      if (!walletAccount || !walletAddress) throw new Error("Connect a wallet to sign this vote.");
      const intentId = duplicate && lastVoteIntent ? lastVoteIntent : crypto.randomUUID();
      const signature = normalizeWalletSignature(await signVote(walletAccount, {
        postId: post.id,
        direction,
        intentId,
      }));
      const response = await canaryApi.vote(post.id, {
        walletAddress,
        direction,
        intentId,
        signature,
      });
      if (duplicate) {
        setVoteState("duplicate");
      } else {
        setLastVoteIntent(intentId);
        setLastVoteDirection(direction);
        setPosts((current) => current.map((post) => (post.id === response.id ? { ...response, token: post.token } : post)));
        setVoteState("success");
      }
    } catch (error) {
      if (error instanceof CanaryApiError && (error.status === 409 || error.code?.includes("duplicate"))) {
        setVoteState("duplicate");
      } else {
        setVoteState("error");
      }
    }
  }

  async function sendPrivateTip() {
    if (!activePost) return;
    setTipMessage("");
    try {
      if (mode === "demo") {
        setTipState("confirming");
        await new Promise((resolve) => setTimeout(resolve, 350));
        setTipState("reconciling");
        await new Promise((resolve) => setTimeout(resolve, 350));
        const next = {
          ...activePost,
          supportScore: Math.round((activePost.supportScore + Number(tipAmount)) * 100) / 100,
          hotRank: activePost.hotRank + Number(tipAmount) * 100,
        };
        setPosts((current) => current.map((post) => (post.id === next.id ? next : post)));
        setTipState("success");
        setTipMessage("Local demo reconciliation completed. No wallet transaction occurred.");
        return;
      }
      if (!walletAccount || !walletAddress) throw new Error("Connect a compatible wallet before tipping.");
      const baseUnits = amountToBaseUnits(tipAmount, activePost.token.decimals);
      setTipState("approval");
      const transactionHash = await submitStrk20Transfer({
        account: walletAccount,
        specs: walletSpecs,
        chain: walletChain,
        token: activePost.token.address,
        recipient: canaryTipPoolAddress,
        amount: baseUnits,
        onSubmitted: () => setTipState("confirming"),
      });
      setTipState("reconciling");
      await canaryApi.reconcileTip(activePost.id, {
        payerWalletAddress: walletAddress,
        transactionHash,
        amount: num.toBigInt(baseUnits).toString(),
      });
      const response = await canaryApi.feed(feedSort);
      setPosts(response.posts.map(withOrganizationToken));
      setTipState("success");
      setTipMessage("Confirmed private tip reconciled. Hot rank now reflects the service response.");
    } catch (error) {
      setTipState("error");
      setTipMessage(error instanceof Error ? error.message : "Private tip failed.");
    }
  }

  async function importClaimReceipt(file: File | undefined) {
    if (!file) return;
    try {
      const receipt = await readJsonFile<ProtectedReceipt>(file);
      setClaimReceipt(receipt);
      setUnlockedClaim(null);
      setChallenge(null);
      setClaimStatus("idle");
      setClaimMessage("Protected receipt loaded. Unlocking remains local.");
    } catch (error) {
      setClaimStatus("invalid");
      setClaimMessage(error instanceof Error ? error.message : "Receipt import failed.");
    }
  }

  async function unlockClaimReceipt() {
    if (!claimReceipt || !activePost) return;
    try {
      const payload = await unlockReceipt(claimReceipt, claimPassword);
      if (payload.reportId !== activePost.reportId) throw new Error("This receipt belongs to a different report.");
      setUnlockedClaim(payload);
      setClaimStatus("idle");
      setClaimMessage("Receipt unlocked locally. Its author key has not left this browser.");
    } catch (error) {
      setUnlockedClaim(null);
      setClaimStatus("invalid");
      setClaimMessage(error instanceof Error ? error.message : "Receipt unlock failed.");
    }
  }

  async function requestChallenge() {
    if (!activePost || !unlockedClaim) return;
    try {
      const nextChallenge: Challenge =
        mode === "demo"
          ? {
              id: randomId("challenge"),
              reportId: activePost.reportId,
              message: `Canary claim challenge for ${activePost.reportId}`,
              messageHash: num.toHex(BigInt(`0x${crypto.getRandomValues(new Uint8Array(30)).reduce((hex, byte) => hex + byte.toString(16).padStart(2, "0"), "")}`)),
              expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
              state: "fresh",
            }
          : (await canaryApi.challenge(activePost.id)).challenge;
      nextChallenge.reportId = activePost.reportId;
      setChallenge(nextChallenge);
      setClaimStatus("idle");
      setClaimMessage("Fresh ten-minute challenge received. Sign it before it expires.");
    } catch (error) {
      setClaimStatus(claimStateFromError(error));
      setClaimMessage(error instanceof Error ? error.message : "Challenge request failed.");
    }
  }

  async function verifyAuthorship() {
    if (!activePost || !unlockedClaim || !challenge) return;
    if (challenge.state !== "fresh" || Date.parse(challenge.expiresAt) <= Date.now()) {
      setClaimStatus(challenge.state === "consumed" ? "consumed" : "expired");
      setClaimMessage(challenge.state === "consumed" ? "This challenge has already been consumed." : "This challenge expired. Request a fresh one.");
      return;
    }
    try {
      const proof = signLocalChallenge(challenge.messageHash, unlockedClaim);
      if (mode === "demo") {
        setVerifiedClaim({
          id: randomId("claim"),
          reportId: activePost.reportId,
          organizationId: activePost.organizationId,
          challengeId: challenge.id,
          claimToken: randomId("demo-claim-token"),
          expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
          rewardAddress: "",
          amountBaseUnits: (5n * 10n ** 18n).toString(),
          token: activePost.token,
          verifiedAt: nowIso(),
          state: "verified",
        });
        setClaimStatus("verified");
        setChallenge({ ...challenge, state: "consumed" });
      } else {
        const response = await canaryApi.claim(activePost.id, {
          challengeId: challenge.id,
          reportHash: unlockedClaim.reportHash,
          authorPublicKey: proof.authorPublicKey,
          signature: proof.signature,
        });
        setVerifiedClaim({
          id: randomId("verified-claim"),
          reportId: activePost.reportId,
          organizationId: activePost.organizationId,
          challengeId: challenge.id,
          claimToken: response.claimToken,
          expiresAt: response.expiresAt,
          rewardAddress: "",
          amountBaseUnits: response.payout.amount,
          token: {
            address: response.payout.tokenAddress,
            symbol: response.payout.tokenSymbol,
            decimals: 18,
          },
          verifiedAt: nowIso(),
          state: "verified",
        });
        setClaimStatus("verified");
        setChallenge({ ...challenge, state: "consumed" });
      }
      setClaimMessage("Authorship verified. Only now may you supply the reward address.");
    } catch (error) {
      setClaimStatus(claimStateFromError(error));
      setClaimMessage(error instanceof Error ? error.message : "Authorship verification failed.");
    }
  }

  async function finalizeClaim() {
    if (!activePost || !verifiedClaim || !/^0x[0-9a-f]+$/i.test(rewardAddress)) {
      setClaimStatus("invalid");
      setClaimMessage("Enter a valid Starknet reward address after verification.");
      return;
    }
    try {
      setVerifiedClaim({ ...verifiedClaim, rewardAddress });
      setClaimStatus("success");
      setClaimMessage("Claim destination accepted in the verified private claim session.");
    } catch (error) {
      setClaimStatus(claimStateFromError(error));
      setClaimMessage(error instanceof Error ? error.message : "Claim finalization failed.");
    }
  }

  async function captureBalanceBefore() {
    if (!walletAccount || !verifiedClaim) return;
    try {
      setClaimMessage("Requesting shielded balance access from the wallet…");
      const raw = await readShieldedBalances({ account: walletAccount, specs: walletSpecs, chain: walletChain });
      setBalanceBefore(extractTokenBalance(raw, verifiedClaim.token.address));
      setClaimMessage("Pre-payout shielded balance captured by explicit user request.");
    } catch (error) {
      setClaimMessage(error instanceof Error ? error.message : "Balance read failed.");
    }
  }

  async function executePayout() {
    if (!verifiedClaim || payoutState !== "idle" || !payoutApproved) return;
    try {
      if (mode === "demo") {
        setPayoutState("confirming");
        await new Promise((resolve) => setTimeout(resolve, 500));
        const demoTransfer: ConfirmedTransfer = {
          transactionHash: randomId("demo-no-chain-tx"),
          amount: formatUnits(BigInt(verifiedClaim.amountBaseUnits), verifiedClaim.token.decimals),
          token: verifiedClaim.token,
          recipient: verifiedClaim.rewardAddress,
          confirmedAt: nowIso(),
          demo: true,
        };
        setConfirmedTransfer(demoTransfer);
        setVerifiedClaim({ ...verifiedClaim, state: "paid" });
        setPayoutState("success");
        setFlow((current) => transition(current, { type: "succeed", step: "complete", message: "Local demo payout completed. No STRK20 transfer was submitted." }));
        return;
      }
      if (!walletAccount) throw new Error("Connect the organization payout wallet.");
      const baseUnits = num.toHex(BigInt(verifiedClaim.amountBaseUnits));
      setPayoutState("approval");
      const transactionHash = await submitStrk20Transfer({
        account: walletAccount,
        specs: walletSpecs,
        chain: walletChain,
        token: verifiedClaim.token.address,
        recipient: verifiedClaim.rewardAddress,
        amount: baseUnits,
        onSubmitted: () => setPayoutState("confirming"),
      });
      setPayoutState("reconciling");
      await canaryApi.payout(activePost?.id ?? verifiedClaim.reportId, {
        claimToken: verifiedClaim.claimToken,
        rewardAddress: verifiedClaim.rewardAddress,
        transactionHash,
      });
      setVerifiedClaim({ ...verifiedClaim, state: "paid" });
      setConfirmedTransfer({
        transactionHash,
        amount: formatUnits(BigInt(verifiedClaim.amountBaseUnits), verifiedClaim.token.decimals),
        token: verifiedClaim.token,
        recipient: verifiedClaim.rewardAddress,
        confirmedAt: nowIso(),
        demo: false,
      });
      setPayoutState("success");
      setFlow((current) => transition(current, { type: "succeed", step: "complete", message: "STRK20 payout confirmed and reconciled." }));
    } catch (error) {
      setPayoutState("error");
      setPayoutMessage(error instanceof Error ? error.message : "Payout failed.");
    }
  }

  async function readBalanceAfter() {
    if (!walletAccount || !confirmedTransfer) return;
    setBalanceState("pending");
    try {
      const raw = await readShieldedBalances({ account: walletAccount, specs: walletSpecs, chain: walletChain });
      setBalanceAfter(extractTokenBalance(raw, confirmedTransfer.token.address));
      setBalanceState("success");
    } catch {
      setBalanceState("error");
    }
  }

  const feedPosts = posts;

  function renderInbox() {
    return (
      <>
        <SectionTitle focusTarget kicker="Secure intake / newsroom desk" title="Choose the inbox that can act." deck="Every desk publishes its encryption key, accepted shielded token, and reward policy before you disclose anything." />
        {booting ? <Notice tone="pending">Generating an ephemeral local demo key and discovering organization inboxes…</Notice> : null}
        {bootMessage ? <Notice tone={mode === "demo" ? "note" : "danger"}>{bootMessage}</Notice> : null}
        {mode === "demo" ? <PublicDemoHelperNotice /> : null}
        <div className={styles.inboxGrid}>
          {organizations.map((organization) => (
            <button
              type="button"
              key={organization.id}
              className={`${styles.inboxSheet} ${selectedOrganizationId === organization.id ? styles.inboxSheetActive : ""}`}
              onClick={() => setSelectedOrganizationId(organization.id)}
            >
              <span className={styles.stamp}>ENCRYPTED INTAKE</span>
              <span className={styles.inboxName}>{organization.name}</span>
              <span className={styles.inboxDescription}>{organization.description}</span>
              <span className={styles.ruleRow}><b>Public encryption key</b><code>{organization.encryptionFingerprint ?? short(organization.reportEncryptionPublicKey.n ?? "JWK", 12, 8)}</code></span>
              <span className={styles.ruleRow}><b>Supported token</b><span>{organization.supportedToken.symbol}</span></span>
              <span className={styles.policy}>{organization.rewardPolicy}</span>
            </button>
          ))}
        </div>
        {mode === "demo" && demoPrivateKey ? (
          <div className={styles.demoKeyBox}>
            <div><b>Local review key</b><span>Generated only for this browser demo. Download it now to test organization-side decryption.</span></div>
            <button className={styles.secondaryButton} type="button" onClick={() => downloadJson("canary-local-review-private-key.jwk", demoPrivateKey)}>Download review key</button>
          </div>
        ) : null}
        <div className={styles.actionRow}>
          <button className={styles.primaryButton} type="button" disabled={!selectedOrganization || booting} onClick={() => setSubmissionStep("report")}>Continue to report <span>→</span></button>
        </div>
      </>
    );
  }

  function renderSubmit() {
    return (
      <>
        <SectionTitle focusTarget kicker="Confidential submission" title="Put the evidence on record—without putting it in the clear." deck="Canary canonicalizes, signs, and encrypts in this browser before the service sees a byte." />
        <form className={styles.formSheet} onSubmit={(event) => { event.preventDefault(); setSubmissionStep("confirm"); }}>
          <div className={styles.sheetIndex}>FORM 02-A</div>
          <label className={styles.field}>
            <span>Report narrative <em>required</em></span>
            <textarea value={reportBody} onChange={(event) => setReportBody(event.target.value)} rows={11} minLength={80} required spellCheck />
            <small>Use concrete chronology and distinguish observation from inference. Plaintext remains in browser memory until encrypted.</small>
          </label>
          <label className={styles.field}>
            <span>Evidence selection</span>
            <input type="file" multiple onChange={(event) => void selectEvidence(event.target.files)} />
            <small>File bytes and metadata are read locally, bounded to 64 KB each / 256 KB total, and included only inside the encrypted package until deliberate release.</small>
          </label>
          {evidence.length ? (
            <ol className={styles.evidenceList}>
              {evidence.map((item) => <li key={`${item.name}-${item.lastModified}`}><span>{item.name}</span><code>{item.type} · {Math.ceil(item.size / 1024)} KB · bytes secured</code></li>)}
            </ol>
          ) : <div className={styles.emptyLine}>No evidence files selected.</div>}
          <label className={styles.field}>
            <span>Receipt password <em>never recoverable</em></span>
            <input type="password" autoComplete="new-password" minLength={10} required value={receiptPassword} onChange={(event) => setReceiptPassword(event.target.value)} placeholder="At least 10 characters" />
            <small>PBKDF2 + AES-GCM protects the receipt and its one-report author secret. The password is never uploaded or logged.</small>
          </label>
          <label className={styles.checkRow}>
            <input type="checkbox" checked={requestedPublicRelease} onChange={(event) => setRequestedPublicRelease(event.target.checked)} />
            <span><b>Prepare for public release after confidential confirmation</b><small>On by default. Nothing becomes public until the receipt is saved and you complete a second irreversible-release confirmation.</small></span>
          </label>
          {mode === "demo" ? (
            <label className={styles.checkRow}>
              <input
                type="checkbox"
                checked={useOnchainDemoCommitment}
                disabled={!walletReadiness.ready}
                onChange={(event) => setUseOnchainDemoCommitment(event.target.checked)}
              />
              <span>
                <b>Also request one private STRK20 commitment on Sepolia</b>
                <small>{walletReadiness.ready
                  ? "The wallet will withdraw 1 base unit to Canary’s pool-bound helper, return it to an open note, and wait for confirmation. Ciphertext still stays in this local demo."
                  : `${walletReadiness.message} This option stays off until a compatible Sepolia privacy wallet is ready.`}</small>
              </span>
            </label>
          ) : null}
          <div className={styles.processRail} aria-label="Encrypted submission stages">
            <span>Canonicalize</span><span>Create Stark authorship key</span><span>Encrypt to newsroom</span><span>Submit ciphertext</span>
          </div>
          <button className={styles.primaryButton} disabled={flow.status === "pending"} type="submit">Continue to confirmation <span>→</span></button>
        </form>
      </>
    );
  }

  function renderSubmitConfirmation() {
    return (
      <>
        <SectionTitle focusTarget kicker="Confirm and submit" title="Review the recipient before Canary encrypts the report." deck="The narrative, evidence, and receipt password remain only in this browser memory until the encrypted package and commitment succeed." />
        <section className={styles.confirmationSheet}>
          <dl>
            <div><dt>Recipient</dt><dd>{selectedOrganization?.name ?? "No active newsroom"}</dd></div>
            <div><dt>Report</dt><dd>{reportBody.trim().length} characters · {evidence.length} evidence file{evidence.length === 1 ? "" : "s"}</dd></div>
            <div><dt>Public release</dt><dd>{requestedPublicRelease ? "Prepared, never automatic" : "Keep confidential after receipt"}</dd></div>
            <div><dt>Receipt</dt><dd>Password stays local and is never recoverable by Canary.</dd></div>
            {mode === "demo" ? <div><dt>Sepolia commitment</dt><dd>{useOnchainDemoCommitment ? "Wallet approval required; ciphertext remains local" : "Not requested — local demo only"}</dd></div> : null}
          </dl>
          <p className={styles.confirmationExcerpt}>{reportBody.trim() || "No report narrative is ready."}</p>
          <div className={styles.splitActions}>
            <button className={styles.secondaryButton} type="button" disabled={flow.status === "pending"} onClick={() => setSubmissionStep("report")}>Back to report</button>
            <button className={styles.primaryButton} type="button" disabled={!selectedOrganization || flow.status === "pending"} onClick={() => void submitEncryptedReport()}>{flow.status === "pending" ? "Encrypting and submitting…" : "Encrypt and submit confidential report"}</button>
          </div>
        </section>
      </>
    );
  }

  function renderSubmitSurface() {
    const steps: { id: SubmissionStage; label: string }[] = [
      { id: "recipient", label: "Recipient" },
      { id: "report", label: "Report" },
      { id: "confirm", label: "Confirm and submit" },
      { id: "receipt", label: "Receipt and release" },
    ];
    return (
      <>
        <ol className={styles.submitStepper} aria-label="Confidential report progress">
          {steps.map((step, index) => <li key={step.id} aria-current={submitStage === step.id ? "step" : undefined}><span>{index + 1}</span>{step.label}</li>)}
        </ol>
        {submitOutcome !== "idle" ? <div className={styles.submissionState} role="status">{submitOutcome === "pending" ? "Submission in progress" : submitOutcome === "confirmed" ? "Submission confirmed" : submitOutcome === "rejected" ? "Submission rejected — review the wallet request and retry deliberately." : submitOutcome === "timed-out" ? "Submission timed out — no report is marked submitted until both encrypted upload and commitment confirm." : "Submission failed — correct the reported problem before retrying."}</div> : null}
        {submitStage === "recipient" ? renderInbox() : null}
        {submitStage === "report" ? renderSubmit() : null}
        {submitStage === "confirm" ? renderSubmitConfirmation() : null}
        {submitStage === "receipt" ? renderReceipt() : null}
      </>
    );
  }

  function renderReceipt() {
    if (!storedReport || !protectedReceipt) return <Notice tone="note">No protected receipt exists in this browser session. Submit a report first.</Notice>;
    const releaseReady = receiptDownloaded && receiptConfirmed;
    return (
      <>
        <SectionTitle focusTarget kicker={mode === "demo" ? "Local demo receipt" : "Submission confirmed"} title="Your receipt is the only path back." deck="Canary does not have a recovery copy of the author secret or password. Save the protected file before leaving this page." />
        <article className={styles.receiptSheet}>
          <div className={styles.receiptSeal}>CONFIDENTIAL<br />RECEIVED</div>
          <dl>
            <div><dt>Report ID</dt><dd><code>{storedReport.id}</code></dd></div>
            <div><dt>Coordinates</dt><dd><code>{storedReport.coordinates}</code></dd></div>
            <div><dt>Report hash</dt><dd><code>{short(storedReport.reportHash, 14, 10)}</code></dd></div>
            <div><dt>Status</dt><dd>{mode === "demo" ? commitmentHash ? "Sepolia commitment confirmed; ciphertext remains local demo only" : "Local demo only — no organization or chain confirmation" : "Commitment and encrypted submission confirmed"}</dd></div>
          </dl>
          <button className={styles.primaryButton} type="button" onClick={saveReceipt}>{receiptDownloaded ? "Download another protected copy" : "Download protected receipt"}</button>
        </article>
        <Notice tone="danger"><b>Loss and sharing warning.</b> Lose either this file or its password and the reward claim cannot be recovered. Anyone with both may claim as the author. Do not upload, email, or paste the receipt into support chats.</Notice>
        <label className={styles.checkRow}>
          <input type="checkbox" disabled={!receiptDownloaded} checked={receiptConfirmed} onChange={(event) => setReceiptConfirmed(event.target.checked)} />
          <span><b>I saved the receipt and password separately.</b><small>This confirmation enables the next step; it does not upload either secret.</small></span>
        </label>
        {requestedPublicRelease ? (
          <div className={`${styles.formSheet} ${!releaseReady ? styles.disabledSheet : ""}`}>
            <div className={styles.sheetIndex}>PUBLIC RELEASE GATE</div>
            <h2>Publication cannot be undone.</h2>
            <p>The full disclosure and released evidence bytes become public and downloadable. Removing the Canary page later cannot erase copied or indexed material.</p>
            <label className={styles.checkRow}>
              <input type="checkbox" disabled={!releaseReady} checked={releaseChecked} onChange={(event) => setReleaseChecked(event.target.checked)} />
              <span><b>I understand the release is irreversible.</b></span>
            </label>
            <label className={styles.field}><span>Type PUBLISH to sign the release</span><input disabled={!releaseReady} value={releaseText} onChange={(event) => setReleaseText(event.target.value)} autoComplete="off" /></label>
            <div className={styles.splitActions}>
              <button className={styles.primaryButton} type="button" disabled={!releaseReady || flow.status === "pending"} onClick={publishDisclosure}>Sign and publish disclosure</button>
              <button className={styles.textButton} type="button" disabled={!releaseReady} onClick={() => navigate("review")}>Keep confidential for review</button>
            </div>
          </div>
        ) : (
          <button className={styles.primaryButton} disabled={!releaseReady} onClick={() => navigate("review")} type="button">Continue to organization review</button>
        )}
      </>
    );
  }

  function renderReview() {
    return (
      <>
        <SectionTitle kicker="Organization workbench" title="Discover ciphertext. Decrypt at the desk." deck="The service stores an envelope; the reviewer imports the organization key locally. Plaintext never returns to the API." />
        <div className={styles.reviewGrid}>
          <section className={styles.workPanel}>
            <div className={styles.panelNumber}>A</div><h2>Ciphertext discovery</h2>
            <p>List report IDs and envelopes without exposing report text.</p>
            <button className={styles.secondaryButton} type="button" onClick={refreshReports}>Refresh encrypted inbox</button>
            <div className={styles.cipherList}>
              {reviewReports.length ? reviewReports.map((report) => (
                <button key={report.id} type="button" onClick={() => decryptSelectedReport(report)} disabled={!reviewKey}>
                  <span><b>{short(report.id, 14, 6)}</b><small>{new Date(report.createdAt).toLocaleString()}</small></span><code>{short(report.reportHash)}</code>
                </button>
              )) : <div className={styles.emptyLine}>No ciphertext discovered.</div>}
            </div>
          </section>
          <section className={styles.workPanel}>
            <div className={styles.panelNumber}>B</div><h2>Local key import</h2>
            <p>Choose the RSA private JWK. It stays in volatile browser memory and is never bundled or sent to an API.</p>
            <label className={styles.fileButton}>Import private JWK<input type="file" accept="application/json,.jwk,.json" onChange={(event) => importReviewKey(event.target.files?.[0])} /></label>
            <span className={`${styles.keyState} ${reviewKey ? styles.keyStateReady : ""}`}>{reviewKey ? "Private key ready locally" : "No private key loaded"}</span>
          </section>
        </div>
        {decryptedDraft ? (
          <article className={styles.decryptedSheet}>
            <div className={styles.stamp}>LOCAL DECRYPTION</div>
            <h2>{reportHeadline(decryptedDraft.body)}</h2>
            {decryptedDraft.body.split("\n").filter(Boolean).map((paragraph, index) => <p key={index}>{paragraph}</p>)}
            <h3>Evidence metadata</h3>
            <div className={styles.authorshipCheck}><b>Authorship package verified</b><code>{short(decryptedDraft.reportHash, 14, 10)} · {short(decryptedDraft.authorPublicKey, 14, 10)}</code></div>
            {decryptedDraft.evidence.length ? <ul>{decryptedDraft.evidence.map((item) => <li key={item.name}><span>{item.name} <code>{item.type} · {Math.ceil(item.size / 1024)} KB</code></span><button className={styles.inlineButton} type="button" onClick={() => downloadEvidence(item)}>Download evidence</button></li>)}</ul> : <div className={styles.emptyLine}>No evidence supplied.</div>}
          </article>
        ) : <Notice tone="note">Import the matching key, then choose a ciphertext. Decrypted text will appear only in this browser view.</Notice>}
        <div className={styles.commitmentBox}>
          <div><b>Submission commitment</b><span>Service mode binds organization, report ID, encrypted digest, canonical report hash, and author public key before ciphertext upload.</span></div>
          {mode === "demo" ? <small>LOCAL DEMO: no commitment transaction was created. A pool-bound Sepolia helper is configured, but this local flow does not invoke it or claim a private transaction.</small> : null}
          {commitmentHash ? <code>{short(commitmentHash, 12, 8)} · confirmed before API submission</code> : <small>No confirmed service-mode commitment in this session.</small>}
        </div>
        <div className={styles.actionRow}><button className={styles.primaryButton} type="button" onClick={() => navigate(storedReport?.status === "published" ? "feed" : "receipt")}>{storedReport?.status === "published" ? "Open public feed" : "Return to release decision"} <span>→</span></button></div>
      </>
    );
  }

  function renderFeed() {
    return (
      <>
        <SectionTitle kicker="Public disclosures" title="Public-interest reports, released by their authors." deck="Browse deliberately public material. Confidential reports remain private unless their author completes a separate, irreversible release." />
        <div className={styles.feedBar}>
          <div className={styles.sortTabs} aria-label="Feed order">
            <button type="button" aria-pressed={feedSort === "hot"} onClick={() => router.push("/")}>Hot</button>
            <button type="button" aria-pressed={feedSort === "new"} onClick={() => router.push("/?sort=new")}>New</button>
          </div>
          <button className={styles.textButton} onClick={() => void refreshFeed(feedSort)} type="button">Refresh feed</button>
        </div>
        {pendingReleases.length ? (
          <aside className={styles.pendingReleases} aria-label="Your pending releases">
            <h2>Your pending releases</h2>
            <p className={styles.pendingReleasesNote}>Visible only in this browser. A release enters the public feed after its on-chain anchor is verified.</p>
            {pendingReleases.map((release) => (
              <div className={styles.pendingRelease} key={release.reportId}>
                <div className={styles.pendingReleaseHead}>
                  <b>{release.title}</b>
                  <span className={`${styles.pendingReleaseState} ${release.state.startsWith("blocked") ? styles.pendingReleaseBlocked : ""}`}>
                    {release.state === "needs_wallet"
                      ? "AWAITING WALLET ANCHOR"
                      : release.state === "awaiting_confirmation"
                        ? "ANCHOR SUBMITTED"
                        : release.state === "blocked_unknown"
                          ? "NEEDS RECONCILIATION"
                          : "BLOCKED"}
                  </span>
                </div>
                <small>Signed {new Date(release.publishedAt).toLocaleString()}</small>
                <p>{release.guidance}</p>
              </div>
            ))}
          </aside>
        ) : null}
        <div className={styles.readerGrid}>
          <div className={styles.feedList}>
            {feedPosts.length ? feedPosts.map((post) => (
            <article className={styles.feedCard} key={post.id}>
              <VoteSigningDisclosure mode={mode} className={`${styles.voteDisclosure} ${styles.feedVoteDisclosure}`} />
              <div className={styles.voteRail}>
                <button type="button" aria-label={`Upvote ${post.headline}`} disabled={voteState === "pending" && activePostId === post.id} onClick={() => void submitVote(post.id, "up")}>↑</button>
                <b aria-live="polite">{post.upvotes - post.downvotes}</b>
                <button type="button" aria-label={`Downvote ${post.headline}`} disabled={voteState === "pending" && activePostId === post.id} onClick={() => void submitVote(post.id, "down")}>↓</button>
              </div>
              <div className={styles.feedBody}>
                <div className={styles.feedMeta}>PUBLISHED {new Date(post.publishedAt).toLocaleDateString()} · VERIFIED AUTHORSHIP</div>
                <h2>{post.headline}</h2>
                <p>{post.disclosure.slice(0, 240)}{post.disclosure.length > 240 ? "…" : ""}</p>
                <Link className={styles.textButton} href={`/post/${encodeURIComponent(post.id)}`}>Open disclosure →</Link>
                {post.publicationStatus === "anchored" || post.publicationStatus === "demo" ? (
                  <VerificationProvenance
                    post={post}
                    explorerBase={canaryExplorerBase[2]}
                    helperAddress={canaryPublicationHelperAddress || undefined}
                    ipfsGateway={canaryIpfsGateway || undefined}
                    className={styles.verificationPanel}
                  />
                ) : null}
                {activePostId === post.id && voteState === "success" ? <small className={styles.voteFeedback}>{voteAcceptedMessage(mode)} The current order stays stable until you refresh or change sort.</small> : null}
                {activePostId === post.id && voteState === "duplicate" ? <small className={styles.voteFeedback}>Duplicate vote retry detected; totals were not changed.</small> : null}
                {activePostId === post.id && voteState === "error" ? <small className={styles.voteFeedback}>Vote signing or submission failed. Reconnect and retry.</small> : null}
              </div>
              <dl className={styles.signalColumn}>
                <div><dt>SUPPORT</dt><dd>{Math.round(post.supportScore)}</dd></div>
              </dl>
            </article>
          )) : (
            <div className={styles.emptyState}><span>NO PUBLIC DISCLOSURES</span><h2>The public ledger is quiet.</h2><p>A confidential report is never shown here unless its author deliberately releases it.</p><Link className={styles.primaryButton} href="/submit">Submit a report</Link></div>
          )}
          </div>
          <aside className={styles.readerAside}>
            <h2>How Canary works</h2>
            <p>Sources encrypt a report for a newsroom, keep a protected authorship receipt, and may later release a separate public version.</p>
            <h3>Privacy boundary</h3>
            <p>Public posts show released text and aggregate signals. Private STRK20 support hides the ordinary sender, receiver, amount, and token graph from public observers, not all timing or endpoint information.</p>
            <Link className={styles.secondaryButton} href="/submit">Submit a report →</Link>
          </aside>
        </div>
        <Notice tone="note">Support score is a rounded aggregate signal, not an exact pooled balance. Signed batch artifacts publish wallet vote proofs for independent verification; tip signals remain bucketed.</Notice>
      </>
    );
  }

  function renderPost() {
    if (postState === "loading" || !activePost) {
      const title = postState === "loading" ? "Loading disclosure…" : postState === "not-found" ? "This disclosure is unavailable." : "This disclosure could not be loaded.";
      const detail = postState === "not-found" ? "No private report or organization information is exposed for an unknown public URL." : "Return to the public ledger and try again.";
      return <div className={styles.emptyState}><h2>{title}</h2><p>{detail}</p><Link className={styles.secondaryButton} href="/">Return to feed</Link></div>;
    }
    const tipPending = ["approval", "confirming", "reconciling"].includes(tipState);
    return (
      <>
        <article className={styles.disclosure}>
          <div className={styles.disclosureMast}><span>PUBLIC DISCLOSURE</span><time>{new Date(activePost.publishedAt).toLocaleString()}</time></div>
          <h1>{activePost.headline}</h1>
          <div className={styles.disclosureDeck}>Report {short(activePost.reportId, 12, 6)} · authorship release signature accepted</div>
          {activePost.publicationStatus === "anchored" || activePost.publicationStatus === "demo" ? (
            <VerificationProvenance
              post={activePost}
              explorerBase={canaryExplorerBase[2]}
              helperAddress={canaryPublicationHelperAddress || undefined}
              ipfsGateway={canaryIpfsGateway || undefined}
              className={styles.verificationPanel}
            />
          ) : null}
          <div className={styles.prose}>{activePost.disclosure.split("\n").filter(Boolean).map((paragraph, index) => <p key={index}>{paragraph}</p>)}</div>
          <aside className={styles.evidenceAside}><h2>Evidence register</h2>{activePost.evidence.length ? <ol>{activePost.evidence.map((item) => <li key={item.name}><b>{item.name}</b><code>{item.type} · {Math.ceil(item.size / 1024)} KB</code><button type="button" onClick={() => downloadEvidence(item)}>Download released evidence</button></li>)}</ol> : <p>No evidence released.</p>}</aside>
        </article>
        <div className={styles.publicActions}>
          <section>
            <div className={styles.actionLabel}>{voteSignalLabel(mode)}</div><h2>Does this disclosure serve the public interest?</h2>
            <VoteSigningDisclosure mode={mode} className={styles.voteDisclosure} />
            <div className={styles.voteButtons}><button disabled={voteState === "pending"} onClick={() => void submitVote(activePost.id, "up")} type="button">↑ Up <b>{activePost.upvotes}</b></button><button disabled={voteState === "pending"} onClick={() => void submitVote(activePost.id, "down")} type="button">↓ Down <b>{activePost.downvotes}</b></button></div>
            {voteState === "success" ? <Notice tone="success">{voteAcceptedMessage(mode)} <button className={styles.inlineButton} type="button" onClick={() => void submitVote(activePost.id, lastVoteDirection, true)}>Retry same vote</button></Notice> : null}
            {voteState === "duplicate" ? <Notice tone="note">Duplicate vote retry detected; totals were not changed.</Notice> : null}
            {voteState === "error" ? <Notice tone="danger">Vote signing or submission failed. Reconnect and retry.</Notice> : null}
          </section>
          <section>
            <div className={styles.actionLabel}>PRIVATE STRK20 SUPPORT</div><h2>Tip without publishing sender, receiver, amount, or token in the private transfer.</h2>
            <label className={styles.inlineAmount}><span>Amount</span><input inputMode="decimal" value={tipAmount} onChange={(event) => setTipAmount(event.target.value)} /><b>{activePost.token.symbol}</b></label>
            <button className={styles.primaryButton} type="button" disabled={tipPending || (mode === "service" && !walletReadiness.ready)} onClick={sendPrivateTip}>{tipState === "approval" ? "Approve in wallet…" : tipState === "confirming" ? "Waiting for Starknet…" : tipState === "reconciling" ? "Reconciling rank…" : mode === "demo" ? "Simulate private tip" : "Approve private tip"}</button>
            {!walletReadiness.ready && mode === "service" ? <Notice tone="danger">{walletReadiness.message}</Notice> : null}
            {tipMessage ? <Notice tone={tipState === "success" ? "success" : "danger"}>{tipMessage}</Notice> : null}
            <small>Gas may be sponsored, but pool-fee UX is still evolving. No public-transfer fallback is used.</small>
          </section>
        </div>
        <div className={styles.actionRow}><Link className={styles.primaryButton} href={`/claim?post=${encodeURIComponent(activePost.id)}`}>I authored this report—claim tips <span>→</span></Link></div>
      </>
    );
  }

  function renderClaim() {
    if (!claimPostId) return <div className={styles.emptyState}><h2>Choose a disclosure before claiming tips.</h2><p>Open the relevant public disclosure so Canary can bind the receipt challenge to that report.</p><Link className={styles.secondaryButton} href="/">Return to feed</Link></div>;
    if (!activePost) return <div className={styles.emptyState}><h2>{postState === "not-found" ? "This disclosure is unavailable." : "Loading disclosure…"}</h2><Link className={styles.secondaryButton} href="/">Return to feed</Link></div>;
    const receiptReady = Boolean(unlockedClaim);
    const challengeFresh = challenge?.state === "fresh" && Date.parse(challenge.expiresAt) > Date.now();
    return (
      <>
        <SectionTitle kicker="Authorship claim" title="Prove you held the receipt—without surrendering it." deck="Import and unlock locally, request a fresh challenge, sign inside the browser, then disclose a reward address only after verification." />
        <div className={styles.claimStates} aria-label="Claim state coverage">
          {(["invalid", "expired", "consumed", "success"] as const).map((state) => <span key={state} className={claimStatus === state ? styles.claimStateActive : ""}>{state === "success" ? "Verified / success" : state}</span>)}
        </div>
        <div className={styles.claimGrid}>
          <section className={styles.claimStep}><span className={styles.stepBadge}>1</span><h2>Import protected receipt</h2><p>Nothing uploads. The file is parsed only in this browser.</p><label className={styles.fileButton}>Choose receipt JSON<input type="file" accept="application/json,.json" onChange={(event) => importClaimReceipt(event.target.files?.[0])} /></label></section>
          <section className={styles.claimStep}><span className={styles.stepBadge}>2</span><h2>Unlock locally</h2><label className={styles.field}><span>Receipt password</span><input type="password" value={claimPassword} onChange={(event) => setClaimPassword(event.target.value)} autoComplete="current-password" /></label><button className={styles.secondaryButton} disabled={!claimReceipt} onClick={unlockClaimReceipt} type="button">Unlock receipt</button></section>
          <section className={styles.claimStep}><span className={styles.stepBadge}>3</span><h2>Fresh challenge</h2><p>Each challenge expires after ten minutes and can be consumed once.</p><button className={styles.secondaryButton} disabled={!receiptReady} onClick={requestChallenge} type="button">Request fresh challenge</button>{challenge ? <code>{short(challenge.messageHash, 12, 8)}<br />expires {new Date(challenge.expiresAt).toLocaleTimeString()}</code> : null}</section>
          <section className={styles.claimStep}><span className={styles.stepBadge}>4</span><h2>Sign locally</h2><p>The protected author secret never enters the request payload.</p><button className={styles.secondaryButton} disabled={!challengeFresh || !receiptReady} onClick={verifyAuthorship} type="button">Sign challenge & verify</button></section>
        </div>
        {mode === "demo" && challenge ? <div className={styles.demoControls}><b>Demo failure states</b><button onClick={() => { setChallenge({ ...challenge, state: "fresh", expiresAt: new Date(Date.now() - 1000).toISOString() }); setClaimStatus("expired"); setClaimMessage("Demo challenge expired. Request a fresh one."); }} type="button">Show expired</button><button onClick={() => { setChallenge({ ...challenge, state: "consumed" }); setClaimStatus("consumed"); setClaimMessage("Demo challenge already consumed."); }} type="button">Show consumed</button></div> : null}
        {claimMessage ? <Notice tone={claimStatus === "success" || claimStatus === "verified" ? "success" : claimStatus === "idle" ? "note" : "danger"}>{claimMessage}</Notice> : null}
        {claimStatus === "verified" || claimStatus === "success" ? (
          <div className={styles.destinationGate}>
            <div className={styles.stamp}>AUTHORSHIP VERIFIED</div><h2>Now provide the private reward destination.</h2>
            <label className={styles.field}><span>Starknet reward address</span><input value={rewardAddress} onChange={(event) => setRewardAddress(event.target.value.trim())} placeholder="0x…" autoComplete="off" /></label>
            <button className={styles.primaryButton} disabled={claimStatus === "success"} onClick={finalizeClaim} type="button">Bind address to verified claim</button>
          </div>
        ) : null}
        {verifiedClaim?.rewardAddress ? (
          <div className={styles.verifiedClaim}>
            <dl><div><dt>Claim</dt><dd>{short(verifiedClaim.id)}</dd></div><div><dt>Reward</dt><dd>{formatUnits(BigInt(verifiedClaim.amountBaseUnits), verifiedClaim.token.decimals)} {verifiedClaim.token.symbol}</dd></div><div><dt>Destination</dt><dd>{short(verifiedClaim.rewardAddress, 10, 8)}</dd></div></dl>
            <button className={styles.secondaryButton} type="button" disabled={!walletReadiness.ready} onClick={captureBalanceBefore}>Read pre-payout shielded balance</button>
            {balanceBefore !== undefined ? <span className={styles.balanceTag}>Before: {formatUnits(balanceBefore, verifiedClaim.token.decimals)} {verifiedClaim.token.symbol}</span> : null}
            <button className={styles.primaryButton} type="button" onClick={() => navigate("payout")}>Send to payout desk →</button>
          </div>
        ) : null}
      </>
    );
  }

  function renderPayout() {
    if (!verifiedClaim) return <div className={styles.emptyState}><h2>No verified claim is ready.</h2><p>Complete the fresh-challenge claim flow first.</p><button className={styles.secondaryButton} onClick={() => navigate("claim")}>Open claim flow</button></div>;
    const payoutBusy = payoutState !== "idle" && payoutState !== "error";
    return (
      <>
        <SectionTitle kicker="Organization payout desk" title="One verified claim. One final transfer." deck="Review the exact Wallet API approval preview. Canary prevents a second submission once payout starts." />
        <div className={styles.approvalPreview}>
          <div className={styles.previewTop}><span>WALLET APPROVAL PREVIEW</span><span>{mode === "demo" ? "LOCAL DEMO — NO CHAIN TX" : "STRK20 TRANSFER"}</span></div>
          <div className={styles.amountHero}>{formatUnits(BigInt(verifiedClaim.amountBaseUnits), verifiedClaim.token.decimals)}<small>{verifiedClaim.token.symbol}</small></div>
          <dl><div><dt>Action</dt><dd>Private in-pool transfer</dd></div><div><dt>Token contract</dt><dd><code>{short(verifiedClaim.token.address, 13, 9)}</code></dd></div><div><dt>Destination</dt><dd><code>{short(verifiedClaim.rewardAddress, 13, 9)}</code></dd></div><div><dt>Claim</dt><dd><code>{verifiedClaim.id}</code></dd></div><div><dt>Network</dt><dd>{walletReadiness.ready ? walletReadiness.network : "Wallet not ready"}</dd></div></dl>
          <label className={styles.checkRow}><input type="checkbox" disabled={payoutBusy} checked={payoutApproved} onChange={(event) => setPayoutApproved(event.target.checked)} /><span><b>I verified the claim, amount, token, and destination.</b><small>The dapp requests exactly one STRK20 transfer. Wallet handles notes, registration, viewing keys, and proof generation.</small></span></label>
          <button className={styles.dangerButton} type="button" disabled={!payoutApproved || payoutBusy || (mode === "service" && !walletReadiness.ready)} onClick={executePayout}>{payoutState === "approval" ? "Awaiting wallet approval…" : payoutState === "confirming" ? "Waiting for chain confirmation…" : payoutState === "reconciling" ? "Reconciling payout…" : payoutState === "success" ? "Payout already submitted" : mode === "demo" ? "Run labeled demo payout" : "Approve one final transfer"}</button>
          {payoutState === "error" ? <Notice tone="danger">{payoutMessage || "Payout failed. No automatic retry or public fallback occurred."}<button className={styles.inlineButton} type="button" onClick={() => setPayoutState("idle")}>Reset for deliberate retry</button></Notice> : null}
          {!walletReadiness.ready && mode === "service" ? <Notice tone="danger">{walletReadiness.message}</Notice> : null}
        </div>
      </>
    );
  }

  function renderComplete() {
    if (!confirmedTransfer) return <div className={styles.emptyState}><h2>No completed payout in this session.</h2><button className={styles.secondaryButton} onClick={() => navigate("payout")}>Return to payout desk</button></div>;
    const change = balanceBefore !== undefined && balanceAfter !== undefined ? balanceAfter - balanceBefore : undefined;
    const explorer = walletChain.includes("534e5f4d41494e") ? canaryExplorerBase[0] : canaryExplorerBase[2];
    return (
      <>
        <SectionTitle kicker="Reward delivery" title={confirmedTransfer.demo ? "Demo flow complete. No chain transfer occurred." : "Private reward confirmed."} deck="Balance access remains a separate, explicit wallet consent—not a hidden capability probe." />
        <div className={`${styles.completionSeal} ${confirmedTransfer.demo ? styles.completionDemo : ""}`}><span>{confirmedTransfer.demo ? "DEMO" : "CONFIRMED"}</span><b>{confirmedTransfer.amount} {confirmedTransfer.token.symbol}</b><small>to {short(confirmedTransfer.recipient, 12, 9)}</small>{confirmedTransfer.demo ? <code>{confirmedTransfer.transactionHash}</code> : <a href={`${explorer}/tx/${confirmedTransfer.transactionHash}`} target="_blank" rel="noreferrer">View confirmed transaction ↗</a>}</div>
        <section className={styles.balancePanel}>
          <div><span className={styles.actionLabel}>EXPLICIT WALLET READ</span><h2>Verify the shielded balance change</h2><p>Canary never called <code>strk20Balances</code> to detect support. Click only if you want the wallet to disclose your shielded balance to this page.</p></div>
          <button className={styles.primaryButton} type="button" disabled={confirmedTransfer.demo || balanceState === "pending" || !walletReadiness.ready} onClick={readBalanceAfter}>{balanceState === "pending" ? "Waiting for wallet consent…" : "Read shielded balance"}</button>
          {confirmedTransfer.demo ? <Notice tone="note">Balance reads are disabled in local demo because a simulated payout must not masquerade as a real STRK20 balance change.</Notice> : null}
          {balanceState === "error" ? <Notice tone="danger">Balance read was rejected or unavailable. The confirmed transaction remains independently verifiable.</Notice> : null}
          <div className={styles.balanceLedger}><div><span>Before</span><b>{formatUnits(balanceBefore, confirmedTransfer.token.decimals)}</b></div><div><span>After</span><b>{formatUnits(balanceAfter, confirmedTransfer.token.decimals)}</b></div><div><span>Change</span><b>{change === undefined ? "Not established" : `${change >= 0n ? "+" : ""}${formatUnits(change, confirmedTransfer.token.decimals)}`}</b></div></div>
        </section>
        <section className={styles.privacyTruth}>
          <div><span className={styles.stamp}>PRIVACY, PRECISELY</span><h2>Confidential does not mean invisible.</h2></div>
          <table><thead><tr><th>Private inside STRK20 pool</th><th>Public on Starknet</th></tr></thead><tbody><tr><td>Sender and receiver of the private transfer</td><td>Deposit and withdrawal amounts on public ERC-20 legs</td></tr><tr><td>Transfer amount and token type</td><td>The fact that an address interacted with the pool</td></tr><tr><td>Which private notes were spent</td><td>Timing of pool interactions</td></tr></tbody></table>
          <p>The wallet—not Canary—holds viewing keys, registers accounts, manages notes, and proves transactions. The reward address is private from public observers, but the verified Canary payout session necessarily sees the destination the claimant supplies. Selective disclosure can reveal information required for a legitimate request without exposing unrelated users; it is not automatic compliance or regulator endorsement.</p>
        </section>
      </>
    );
  }

  function renderDesk() {
    return (
      <>
        {renderReview()}
        {verifiedClaim ? (confirmedTransfer ? renderComplete() : renderPayout()) : (
          <Notice tone="note">A verified claim becomes available to this desk only in the active browser session after the receipt-based claim flow completes. Canary never places a claim token or reward destination in a URL or browser storage.</Notice>
        )}
      </>
    );
  }

  const content = surface === "feed"
    ? renderFeed()
    : surface === "post"
      ? renderPost()
      : surface === "submit"
        ? renderSubmitSurface()
        : surface === "claim"
          ? renderClaim()
          : renderDesk();

  const claimHref = activePost ? `/claim?post=${encodeURIComponent(activePost.id)}` : "/claim";
  const protectDraftNavigation = (event: React.MouseEvent<HTMLAnchorElement>) => {
    if (!confirmDraftDiscard()) event.preventDefault();
  };

  return (
    <div className={styles.appShell}>
      <header className={styles.masthead}>
        <Link className={styles.wordmark} href="/" onClick={protectDraftNavigation} aria-label="Canary public disclosures"><span className={styles.canaryMark}>C</span><span><b>CANARY</b><small>PUBLIC-INTEREST DISCLOSURES</small></span></Link>
        <Link className={styles.mobileSubmit} href="/submit" onClick={protectDraftNavigation}>Submit</Link>
        <nav className={styles.globalNav} aria-label="Canary navigation">
          <Link className={styles.submitLink} href="/submit" onClick={protectDraftNavigation}>Submit a report</Link>
          <Link href={claimHref} onClick={protectDraftNavigation}>Claim tips</Link>
          <Link href="/desk" onClick={protectDraftNavigation}>Desk</Link>
        </nav>
        <div className={styles.walletArea}><span className={`${styles.modeFlag} ${mode === "demo" ? styles.modeDemo : ""}`}>{mode === "demo" ? "LOCAL DEMO" : "SERVICE MODE"}</span><SelectWallet variant="nav" /><details className={styles.utilityMenu}><summary>More</summary><Link href={claimHref} onClick={protectDraftNavigation}>Claim tips</Link><Link href="/desk" onClick={protectDraftNavigation}>Desk</Link></details></div>
      </header>
      <main className={styles.main} id="main-content">
        <StatusLine flow={flow} />
        <div className={styles.screen} key={`${surface}-${pathname}`}>{content}</div>
      </main>
      <footer className={styles.footer}><span>CANARY / PUBLIC-INTEREST DISCLOSURE</span><span>CONFIDENTIAL BY DEFAULT · DISCLOSURE BY DELIBERATE ACT</span></footer>
    </div>
  );
}
