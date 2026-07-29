import { hash, num } from "starknet";
import { feltPairFromSha256Hex } from "@/domain/cid";

export const CANARY_PUBLISH_DOMAIN = "CANARY_PUBLISH:V1" as const;

const POOL_ADDRESS_PLACEHOLDER = "${poolAddress}" as const;
const OPEN_NOTE_ID_PLACEHOLDER = "${openNoteIds[0]}" as const;

type FeltInput = string | number | bigint;

export interface PublishAnchorInvokeInput {
  reportId: string;
  /** SHA-256 of the complete canonical ReleasedReportArtifact bytes. */
  releasedArtifactSha256: string;
  authorPublicKey: string;
  token: string;
  amount: string;
}

export type PublishAnchorInvokeCalldata = readonly [
  domain: string,
  reportIdHash: string,
  releasedArtifactSha256High: string,
  releasedArtifactSha256Low: string,
  authorPublicKeyHash: string,
  token: string,
  amount: string,
  poolAddress: typeof POOL_ADDRESS_PLACEHOLDER,
  openNoteId: typeof OPEN_NOTE_ID_PLACEHOLDER,
];

export type AnchorBatchCalldata = readonly [
  sequence: string,
  reportCount: string,
  signedArtifactSha256High: string,
  signedArtifactSha256Low: string,
];

const toMinimalHex = (value: FeltInput): string =>
  num.toHex(num.toBigInt(value));

const feltForText = (value: string): string =>
  toMinimalHex(hash.starknetKeccak(value));

/**
 * Exact `privacy_invoke` calldata for anchoring a released report artifact.
 * The caller supplies the already reviewed artifact digest; this descriptor
 * never hashes a bare PublicReportPackage.
 */
export function buildPublishAnchorInvoke(
  input: PublishAnchorInvokeInput,
): PublishAnchorInvokeCalldata {
  const [artifactHigh, artifactLow] = feltPairFromSha256Hex(
    input.releasedArtifactSha256,
  );

  return [
    feltForText(CANARY_PUBLISH_DOMAIN),
    feltForText(input.reportId),
    toMinimalHex(artifactHigh),
    toMinimalHex(artifactLow),
    feltForText(input.authorPublicKey),
    toMinimalHex(input.token),
    toMinimalHex(input.amount),
    POOL_ADDRESS_PLACEHOLDER,
    OPEN_NOTE_ID_PLACEHOLDER,
  ];
}

/** Exact four-argument calldata for the operator-only `anchor_batch` call. */
export function anchorBatchCalldata(
  sequence: FeltInput,
  reportCount: FeltInput,
  signedArtifactSha256: string,
): AnchorBatchCalldata {
  const [artifactHigh, artifactLow] = feltPairFromSha256Hex(
    signedArtifactSha256,
  );

  return [
    toMinimalHex(sequence),
    toMinimalHex(reportCount),
    toMinimalHex(artifactHigh),
    toMinimalHex(artifactLow),
  ];
}
