import { RpcProvider, hash, num, typedData as typedDataUtils } from "starknet";
import type { TypedData } from "starknet";
import type {
  TransferVerificationInput,
  WalletVoteVerificationInput,
} from "./ports";
import type { CommitmentCoordinates } from "@/contracts/canaryCommitment";

/**
 * Self-hosted trusted verifier implementations backed by direct Starknet RPC
 * reads. These are the organization-operated services the HTTP adapters call:
 * they verify chain state and never trust caller-supplied confirmations.
 */

const SEPOLIA_RPC_URL =
  process.env.CANARY_SERVER_RPC_URL ?? "https://starknet-sepolia-rpc.publicnode.com";

const provider = new RpcProvider({ nodeUrl: SEPOLIA_RPC_URL });

const COMMITMENT_RECORDED_SELECTOR = num.toHex(hash.starknetKeccak("CommitmentRecorded"));
const VALID_SHORT_STRING = 0x56414c4944n; // 'VALID'

const feltEq = (a: string, b: string) => num.toBigInt(a) === num.toBigInt(b);
const textFelt = (value: string) => num.toBigInt(hash.starknetKeccak(value));

interface AcceptedReceipt {
  events: { from_address: string; keys: string[]; data: string[] }[];
}

/** Returns the receipt only when the transaction executed and is accepted. */
async function acceptedReceipt(transactionHash: string): Promise<AcceptedReceipt | null> {
  const raw: any = await provider.getTransactionReceipt(transactionHash);
  const receipt = raw?.value ?? raw;
  if (receipt?.execution_status !== "SUCCEEDED") return null;
  if (receipt?.finality_status !== "ACCEPTED_ON_L2" && receipt?.finality_status !== "ACCEPTED_ON_L1") {
    return null;
  }
  return receipt as AcceptedReceipt;
}

export type CommitmentVerifierResponse =
  | ({ confirmed: true } & CommitmentCoordinates & { transactionHash: string })
  | { confirmed: false; reason: string };

/**
 * Verify a report commitment against both the transaction receipt and the
 * helper's stored state, comparing the exact calldata encodings the app
 * committed (starknetKeccak text hashes, raw report hash, token, amount).
 */
export async function verifyCommitmentOnChain(
  input: CommitmentCoordinates & { transactionHash: string },
): Promise<CommitmentVerifierResponse> {
  if (input.chainId !== "SN_SEPOLIA") return { confirmed: false, reason: "wrong_chain" };
  let receipt: AcceptedReceipt | null;
  try {
    receipt = await acceptedReceipt(input.transactionHash);
  } catch {
    return { confirmed: false, reason: "receipt_unavailable" };
  }
  if (!receipt) return { confirmed: false, reason: "transaction_not_accepted" };

  const reportIdHash = textFelt(input.reportId);
  const recorded = receipt.events.find(
    (event) =>
      feltEq(event.from_address, input.helperAddress) &&
      event.keys.length >= 2 &&
      feltEq(event.keys[0], COMMITMENT_RECORDED_SELECTOR) &&
      num.toBigInt(event.keys[1]) === reportIdHash,
  );
  if (!recorded || recorded.data.length < 4) {
    return { confirmed: false, reason: "commitment_event_missing" };
  }
  const [encryptedDigestHash, reportHash, authorPublicKeyHash, amount] = recorded.data;
  const eventMatches =
    num.toBigInt(encryptedDigestHash) === textFelt(input.encryptedDigest) &&
    feltEq(reportHash, input.reportHash) &&
    num.toBigInt(authorPublicKeyHash) === textFelt(input.authorPublicKey) &&
    feltEq(amount, input.amount);
  if (!eventMatches) return { confirmed: false, reason: "commitment_event_mismatch" };

  // The event proves the write; the stored record proves it was not replaced
  // and binds the token the helper approved.
  try {
    const record = await provider.callContract({
      contractAddress: input.helperAddress,
      entrypoint: "get_commitment",
      calldata: [num.toHex(reportIdHash)],
    });
    // CommitmentRecord: encrypted_digest_hash, report_hash,
    // author_public_key_hash, token, amount, note_id
    if (record.length < 6 || !feltEq(record[3], input.tokenAddress) || !feltEq(record[4], input.amount)) {
      return { confirmed: false, reason: "commitment_state_mismatch" };
    }
  } catch {
    return { confirmed: false, reason: "commitment_state_unavailable" };
  }

  return {
    confirmed: true,
    transactionHash: input.transactionHash,
    chainId: input.chainId,
    helperAddress: input.helperAddress,
    tokenAddress: input.tokenAddress,
    amount: input.amount,
    organizationId: input.organizationId,
    reportId: input.reportId,
    reportHash: input.reportHash,
    encryptedDigest: input.encryptedDigest,
    authorPublicKey: input.authorPublicKey,
    storageCid: input.storageCid,
  };
}

export interface ReconcilerResponse {
  transactionStatus: "confirmed" | "failed";
  reconciled: boolean;
  reason?: string;
}

/**
 * Organization-side reconciliation for private transfers: confirms the
 * transaction executed, is accepted, and interacted with the configured
 * STRK20 pool. Private amounts are not publicly observable; pool interaction
 * plus finality is the strongest public evidence available to this service.
 */
export async function reconcileTransferOnChain(
  input: TransferVerificationInput,
  poolAddress: string,
): Promise<ReconcilerResponse> {
  let receipt: AcceptedReceipt | null;
  try {
    receipt = await acceptedReceipt(input.transactionHash);
  } catch {
    return { transactionStatus: "failed", reconciled: false, reason: "receipt_unavailable" };
  }
  if (!receipt) {
    return { transactionStatus: "failed", reconciled: false, reason: "transaction_not_accepted" };
  }
  const touchedPool = receipt.events.some((event) => feltEq(event.from_address, poolAddress));
  if (!touchedPool) {
    return { transactionStatus: "failed", reconciled: false, reason: "no_pool_interaction" };
  }
  return { transactionStatus: "confirmed", reconciled: true };
}

/**
 * Verify the Canary Vote typed-data signature against the signer account's
 * on-chain `is_valid_signature` entry point.
 */
export async function verifyWalletVoteOnChain(
  input: WalletVoteVerificationInput,
): Promise<{ valid: boolean }> {
  try {
    const messageHash = typedDataUtils.getMessageHash(
      input.typedData as unknown as TypedData,
      input.walletAddress,
    );
    const result = await provider.callContract({
      contractAddress: input.walletAddress,
      entrypoint: "is_valid_signature",
      calldata: [
        num.toHex(messageHash),
        num.toHex(input.signature.length),
        ...input.signature.map((part) => num.toHex(num.toBigInt(part))),
      ],
    });
    const verdict = num.toBigInt(result[0] ?? "0x0");
    return { valid: verdict === VALID_SHORT_STRING || verdict === 1n };
  } catch {
    return { valid: false };
  }
}
