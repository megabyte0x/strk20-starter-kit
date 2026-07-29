import { addrSTRK } from "@/utils/constants";
import type { PublicationPostPayload } from "./flow";
import type {
  Challenge,
  CiphertextEnvelope,
  EvidencePayload,
  Organization,
  PublicPost,
  ServiceErrorEnvelope,
  StoredReport,
} from "./types";

export class CanaryApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code?: string,
  ) {
    super(message);
  }
}

interface RawOrganization {
  id: string;
  name: string;
  slug: string;
  encryptionPublicKey: string;
  rewardTokenAddress: string;
  rewardTokenSymbol: string;
  minimumTip: string;
}

interface RawReport {
  id: string;
  organizationId: string;
  reportHash: string;
  encryptedDigest?: string;
  authorPublicKey?: string;
  authorSignature?: { r: string; s: string };
  envelope: CiphertextEnvelope;
  storageCid: string;
  status: string;
  confirmationKind: "chain" | "demo";
  createdAt: string;
  publishedAt?: string;
  postId?: string;
}

interface RawPost {
  id: string;
  reportId: string;
  organizationId: string;
  publicPackage: {
    title: string;
    summary: string;
    body: string;
    evidence: Array<{ label: string; url?: string; content?: string }>;
  };
  publishedAt: string;
  upvotes: number;
  downvotes: number;
  supportScore: number;
  hotScore: number;
  publicationStatus: "pending" | "anchored" | "failed" | "demo";
  publicationRetryable?: boolean;
  releasedArtifactCid?: string;
  anchor?: {
    transactionHash?: string;
    replication: "local" | "replicated" | "failed";
    verification: "anchored" | "local-demo";
  };
}

function messageFromEnvelope(value: unknown, fallback: string): { message: string; code?: string } {
  const envelope = (value ?? {}) as ServiceErrorEnvelope;
  if (typeof envelope.error === "string") return { message: envelope.error, code: envelope.code };
  if (envelope.error && typeof envelope.error === "object") {
    return {
      message: envelope.error.message ?? fallback,
      code: envelope.error.code ?? envelope.code,
    };
  }
  return { message: envelope.message ?? fallback, code: envelope.code };
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { "content-type": "application/json", ...(init?.headers ?? {}) },
    cache: "no-store",
  });
  const value: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const parsed = messageFromEnvelope(value, `Request failed (${response.status}).`);
    throw new CanaryApiError(parsed.message, response.status, parsed.code);
  }
  return value as T;
}

function parseEncryptionJwk(value: string): JsonWebKey {
  try {
    const parsed = JSON.parse(value) as JsonWebKey;
    if (parsed.kty !== "RSA" || !parsed.n || !parsed.e) throw new Error("not an RSA JWK");
    return parsed;
  } catch {
    throw new Error("Organization encryption key is not a valid RSA public JWK.");
  }
}

// The service seeds "0x0" when CANARY_REWARD_TOKEN_ADDRESS is unset. Any zero
// value must fall back to STRK here, or wallet actions target token 0x0 and the
// wallet reports an insufficient balance regardless of the user's real funds.
export function resolveRewardTokenAddress(raw: string): string {
  if (!raw || /^0x0*$/i.test(raw)) return addrSTRK;
  return raw;
}

function organization(raw: RawOrganization): Organization {
  const rewardTokenAddress = resolveRewardTokenAddress(raw.rewardTokenAddress);
  return {
    id: raw.id,
    name: raw.name,
    slug: raw.slug,
    description: "Public-interest reporting desk with locally decrypted confidential intake.",
    reportEncryptionPublicKey: parseEncryptionJwk(raw.encryptionPublicKey),
    supportedToken: {
      address: rewardTokenAddress,
      symbol: rewardTokenAddress === addrSTRK ? "STRK" : raw.rewardTokenSymbol || "STRK",
      decimals: 18,
    },
    rewardPolicy: `Verified claims may receive confirmed reconciled tips. Minimum private tip: ${raw.minimumTip} base units.`,
    encryptionFingerprint: `${raw.encryptionPublicKey.slice(0, 12)}…${raw.encryptionPublicKey.slice(-8)}`,
  };
}

function storedReport(raw: RawReport): StoredReport {
  return {
    id: raw.id,
    organizationId: raw.organizationId,
    coordinates: raw.storageCid,
    createdAt: raw.createdAt,
    status: raw.publishedAt ? "published" : "submitted",
    reportHash: raw.reportHash,
    encryptedDigest: raw.encryptedDigest ?? "",
    canonicalReportHash: raw.reportHash,
    authorPublicKey: raw.authorPublicKey ?? "",
    signature: raw.authorSignature ?? { r: "", s: "" },
    ciphertextEnvelope: raw.envelope,
  };
}

function evidenceFromRaw(entry: RawPost["publicPackage"]["evidence"][number]): EvidencePayload {
  let metadata: Partial<EvidencePayload> = {};
  if (entry.content) {
    try {
      metadata = JSON.parse(entry.content) as Partial<EvidencePayload>;
    } catch {
      // Public evidence content may be human-readable rather than metadata JSON.
    }
  }
  return {
    name: metadata.name ?? entry.label,
    type: metadata.type ?? (entry.url ? "text/uri-list" : "text/plain"),
    size: metadata.size ?? entry.content?.length ?? 0,
    lastModified: metadata.lastModified ?? 0,
    encoding: "base64",
    contentBase64: metadata.contentBase64 ?? "",
  };
}

function post(raw: RawPost): PublicPost {
  const base = {
    id: raw.id,
    reportId: raw.reportId,
    organizationId: raw.organizationId,
    headline: raw.publicPackage.title,
    disclosure: raw.publicPackage.body,
    evidence: raw.publicPackage.evidence.map(evidenceFromRaw),
    publishedAt: raw.publishedAt,
    upvotes: raw.upvotes,
    downvotes: raw.downvotes,
    supportScore: raw.supportScore,
    hotRank: raw.hotScore,
    token: { address: addrSTRK, symbol: "STRK", decimals: 18 },
  };
  if (raw.publicationStatus === "anchored") {
    if (
      !raw.releasedArtifactCid ||
      !raw.anchor?.transactionHash ||
      raw.anchor.verification !== "anchored"
    ) {
      throw new Error("Anchored post verification provenance is missing.");
    }
    return {
      ...base,
      publicationStatus: raw.publicationStatus,
      releasedArtifactCid: raw.releasedArtifactCid,
      anchor: {
        transactionHash: raw.anchor.transactionHash,
        replication: raw.anchor.replication,
        verification: raw.anchor.verification,
      },
    };
  }
  if (raw.publicationStatus === "demo") {
    if (!raw.releasedArtifactCid || raw.anchor?.verification !== "local-demo") {
      throw new Error("Demo post verification provenance is missing.");
    }
    return {
      ...base,
      publicationStatus: raw.publicationStatus,
      releasedArtifactCid: raw.releasedArtifactCid,
      anchor: {
        replication: raw.anchor.replication,
        verification: raw.anchor.verification,
      },
    };
  }
  if (raw.publicationStatus === "failed") {
    return {
      ...base,
      publicationStatus: raw.publicationStatus,
      publicationRetryable: raw.publicationRetryable === true,
    };
  }
  return { ...base, publicationStatus: raw.publicationStatus };
}

export const canaryApi = {
  organizations: async () => {
    const response = await request<{ mode: "demo" | "service"; organizations: RawOrganization[] }>("/api/organizations");
    return { mode: response.mode, organizations: response.organizations.map(organization) };
  },
  reports: async () => {
    const response = await request<{ reports: RawReport[] }>("/api/reports");
    return { reports: response.reports.map(storedReport) };
  },
  submitReport: async (payload: ReturnType<typeof publicReportPayload>) => {
    const response = await request<RawReport>("/api/reports", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    return { report: storedReport(response) };
  },
  publishReport: async (reportId: string, payload: PublicationPostPayload) =>
    post(await request<RawPost>(`/api/reports/${encodeURIComponent(reportId)}/publish`, {
      method: "POST",
      body: JSON.stringify(payload),
    })),
  feed: async (sort: "hot" | "new" = "hot") => {
    const response = await request<{ posts: RawPost[] }>(`/api/feed?sort=${sort}`);
    return { posts: response.posts.map(post) };
  },
  post: async (postId: string) =>
    post(await request<RawPost>(`/api/posts/${encodeURIComponent(postId)}`)),
  vote: async (postId: string, payload: Record<string, unknown>) =>
    post(await request<RawPost>(`/api/posts/${encodeURIComponent(postId)}/votes`, {
      method: "POST",
      body: JSON.stringify(payload),
    })),
  reconcileTip: (postId: string, payload: Record<string, unknown>) =>
    request<{ id: string; status: string; confirmationKind: "chain" | "demo" }>(
      `/api/posts/${encodeURIComponent(postId)}/tips`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
  challenge: async (postId: string) => {
    const raw = await request<{ id: string; message: string; messageHash: string; expiresAt: string }>(
      `/api/posts/${encodeURIComponent(postId)}/challenges`,
      { method: "POST", body: "{}" },
    );
    const challenge: Challenge = {
      ...raw,
      reportId: "",
      state: "fresh",
    };
    return { challenge };
  },
  claim: (postId: string, payload: Record<string, unknown>) =>
    request<{
      claimToken: string;
      expiresAt: string;
      payout: { tokenAddress: string; tokenSymbol: string; amount: string };
    }>(`/api/posts/${encodeURIComponent(postId)}/claims`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  payout: (postId: string, payload: Record<string, unknown>) =>
    request<{ id: string; status: string; confirmationKind: "chain" | "demo" }>(
      `/api/posts/${encodeURIComponent(postId)}/payouts`,
      { method: "POST", body: JSON.stringify(payload) },
    ),
};

export function publicReportPayload(input: {
  reportId: string;
  organizationId: string;
  reportHash: string;
  encryptedDigest: string;
  authorPublicKey: string;
  authorSignature: { r: string; s: string };
  commitmentTransactionHash: string;
  envelope: CiphertextEnvelope;
}) {
  return {
    reportId: input.reportId,
    organizationId: input.organizationId,
    reportHash: input.reportHash,
    encryptedDigest: input.encryptedDigest,
    authorPublicKey: input.authorPublicKey,
    authorSignature: input.authorSignature,
    commitmentTransactionHash: input.commitmentTransactionHash,
    envelope: input.envelope,
  };
}

export function confirmsIrreversibleRelease(value: string, checked: boolean): boolean {
  return checked && value.trim().toUpperCase() === "PUBLISH";
}
