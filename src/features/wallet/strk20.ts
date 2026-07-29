import type { TypedData, WALLET_API } from "@starknet-io/types-js";
import { hash, num } from "starknet";
import type { WalletAccountV6 } from "starknet";
import {
  CANARY_COMMITMENT_AMOUNT_BASE_UNITS,
  CANARY_COMMITMENT_DOMAIN,
} from "@/contracts/canaryCommitment";
import { buildPublishAnchorInvoke } from "@/contracts/canaryPublication";
import {
  addrSTRK,
  canaryCommitmentHelperAddress,
  myFrontendProviders,
} from "@/utils/constants";
import { providerIndexForChain } from "./session";

export type WalletGateCode =
  | "not_connected"
  | "unsupported_wallet"
  | "wrong_network"
  | "missing_config";

export type WalletGate =
  | { ready: true; providerIndex: 2; network: "SEPOLIA" }
  | { ready: false; code: WalletGateCode; message: string };

export type Strk20FailureCode =
  | "rejected"
  | "screening_declined"
  | "insufficient_private_balance"
  | "proof_failed"
  | "submission_failed"
  | "submission_unknown"
  | "known_not_submitted"
  | "reverted"
  | "confirmation_delayed";

export class Strk20ActionError extends Error {
  constructor(
    readonly code: Strk20FailureCode,
    message: string,
    readonly transactionHash?: string,
  ) {
    super(message);
  }
}

// Wallet-API FELT values must be minimal hex with no zero padding
// (^0x(0|[a-fA-F1-9][a-fA-F0-9]{0,62})$). Zero-padded addresses like the
// 0x04718f… STRK token fail the wallet's payload schema validation with
// INVALID_REQUEST_PAYLOAD, so every felt/address is normalized before it
// enters a wallet request.
function toWalletFelt(value: string): string {
  return num.toHex(num.toBigInt(value));
}

const feltForText = (value: string) => num.toHex(hash.starknetKeccak(value));

type CommitmentEventSource = {
  getBlockNumber(): Promise<number>;
  getEvents(filter: {
    address: string;
    keys: string[][];
    from_block: { block_number: number };
    to_block: "latest";
    chunk_size: number;
  }): Promise<{ events: { transaction_hash: string }[] }>;
};

/**
 * Recover a commitment transaction hash by watching the helper's
 * CommitmentRecorded event for `reportIdHash`. STRK20 proving can outlive the
 * wallet extension's response channel, so the submitted transaction may land
 * on-chain while the dapp's wallet promise never settles. Resolves null when
 * polling ends (timeout or `isSettled`) without a match.
 */
export async function waitForCommitmentRecorded(
  provider: CommitmentEventSource,
  input: {
    helper: string;
    reportIdHash: string;
    intervalMs?: number;
    timeoutMs?: number;
    isSettled?: () => boolean;
  },
): Promise<string | null> {
  return waitForHelperEvent(provider, {
    ...input,
    keys: [[feltForText("CommitmentRecorded")], [input.reportIdHash]],
  });
}

/**
 * Recover a publication transaction hash by watching the publication helper's
 * ReportPublished event for `reportIdHash`. The report id hash is the third
 * event key, after the selector and the assigned report sequence.
 */
export async function waitForReportPublished(
  provider: CommitmentEventSource,
  input: {
    helper: string;
    reportIdHash: string;
    intervalMs?: number;
    timeoutMs?: number;
    isSettled?: () => boolean;
  },
): Promise<string | null> {
  return waitForHelperEvent(provider, {
    ...input,
    keys: [[feltForText("ReportPublished")], [], [input.reportIdHash]],
  });
}

async function waitForHelperEvent(
  provider: CommitmentEventSource,
  input: {
    helper: string;
    keys: string[][];
    intervalMs?: number;
    timeoutMs?: number;
    isSettled?: () => boolean;
  },
): Promise<string | null> {
  const intervalMs = input.intervalMs ?? 10_000;
  const timeoutMs = input.timeoutMs ?? 600_000;
  const startedAt = Date.now();
  let fromBlock = 0;
  try {
    // Small look-back so an event emitted moments before polling starts is
    // still observed.
    fromBlock = Math.max(0, (await provider.getBlockNumber()) - 60);
  } catch {
    // keep scanning from genesis if the block number is unavailable
  }
  while (Date.now() - startedAt < timeoutMs) {
    if (input.isSettled?.()) return null;
    try {
      const { events } = await provider.getEvents({
        address: toWalletFelt(input.helper),
        keys: input.keys,
        from_block: { block_number: fromBlock },
        to_block: "latest",
        chunk_size: 5,
      });
      if (events.length > 0) return events[0].transaction_hash;
    } catch {
      // transient RPC failures must not abort recovery
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  return null;
}

export function supportsWalletApi(specs: string[]): boolean {
  return specs.some((spec) => {
    const match = spec.match(/(?:^|[^\d])(\d+)\.(\d+)(?:\.(\d+))?/);
    if (!match) return false;
    const major = Number(match[1]);
    const minor = Number(match[2]);
    return major > 0 || minor >= 10;
  });
}

export function walletGate(input: {
  account?: WalletAccountV6;
  specs: string[];
  chain: string;
  requiredAddress?: string;
}): WalletGate {
  if (!input.account) {
    return { ready: false, code: "not_connected", message: "Connect a Starknet wallet first." };
  }
  if (!supportsWalletApi(input.specs)) {
    return {
      ready: false,
      code: "unsupported_wallet",
      message: "This wallet does not expose Wallet API 0.10 or newer with STRK20 actions.",
    };
  }
  const providerIndex = providerIndexForChain(input.chain);
  if (providerIndex === undefined) {
    return {
      ready: false,
      code: "wrong_network",
      message: "Switch the wallet to Starknet Sepolia.",
    };
  }
  if (input.requiredAddress && !/^0x[0-9a-f]+$/i.test(input.requiredAddress)) {
    return {
      ready: false,
      code: "missing_config",
      message: "The required token, destination, or helper address is not configured.",
    };
  }
  return {
    ready: true,
    providerIndex,
    network: "SEPOLIA",
  };
}

function classifyWalletError(error: unknown): Strk20ActionError {
  const message = error instanceof Error ? error.message : String(error);
  const normalized = message.toLowerCase();
  if (normalized.includes("reject") || normalized.includes("denied") || normalized.includes("cancel")) {
    return new Strk20ActionError("rejected", "Wallet approval was rejected. You can retry safely.");
  }
  if (normalized.includes("screen")) {
    return new Strk20ActionError(
      "screening_declined",
      "The protocol deposit screening step declined this action. Self-hosted proving cannot bypass screening.",
    );
  }
  if (normalized.includes("balance") || normalized.includes("insufficient")) {
    return new Strk20ActionError(
      "insufficient_private_balance",
      "The wallet reported insufficient shielded balance for this action.",
    );
  }
  if (normalized.includes("proof") || normalized.includes("prover")) {
    return new Strk20ActionError(
      "proof_failed",
      "Private transaction proving failed. No public-transfer fallback was attempted.",
    );
  }
  return new Strk20ActionError("submission_failed", message || "Wallet submission failed.");
}

// Wallet errors that provably precede submission: the request never reached
// the network, so retrying is safe and no chain reconciliation is needed.
function walletReportsNotSubmitted(error: unknown): boolean {
  const message = (error instanceof Error ? error.message : String(error)).toLowerCase();
  return (
    message.includes("invalid_request_payload") ||
    message.includes("invalid request payload") ||
    message.includes("api_version_not_supported") ||
    message.includes("unlisted_network")
  );
}

function objectValue(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : undefined;
}

export async function submitStrk20Transfer(input: {
  account: WalletAccountV6;
  specs: string[];
  chain: string;
  token?: string;
  recipient: string;
  amount: string;
  onSubmitted?: (transactionHash: string) => void;
}): Promise<string> {
  const token = input.token ?? addrSTRK;
  const gate = walletGate({
    account: input.account,
    specs: input.specs,
    chain: input.chain,
    requiredAddress: input.recipient,
  });
  if (!gate.ready) throw new Strk20ActionError("submission_failed", gate.message);
  let transactionHash: string;
  try {
    const result = await input.account.strk20InvokeTransaction(
      buildTransferActions({ token, amount: input.amount, recipient: input.recipient }),
    );
    transactionHash = result.transaction_hash;
    input.onSubmitted?.(transactionHash);
  } catch (error) {
    throw classifyWalletError(error);
  }
  try {
    const receipt: any = await myFrontendProviders[gate.providerIndex].waitForTransaction(
      transactionHash,
      { retries: 120, retryInterval: 3000 },
    );
    const value = receipt?.value ?? receipt;
    if (value?.execution_status === "REVERTED") {
      throw new Strk20ActionError(
        "reverted",
        "The private transfer reverted on Starknet.",
        transactionHash,
      );
    }
  } catch (error) {
    if (error instanceof Strk20ActionError) throw error;
    throw new Strk20ActionError(
      "confirmation_delayed",
      "The transfer was submitted but confirmation is delayed. Keep the transaction hash and retry reconciliation.",
      transactionHash,
    );
  }
  return transactionHash;
}

export async function readShieldedBalances(input: {
  account: WalletAccountV6;
  specs: string[];
  chain: string;
}) {
  const gate = walletGate(input);
  if (!gate.ready) throw new Strk20ActionError("submission_failed", gate.message);
  // This is intentionally reachable only from an explicit user click. It is
  // never used for capability detection because it triggers a wallet consent.
  return input.account.strk20Balances([]);
}

export function buildTransferActions(input: {
  token?: string;
  amount: string;
  recipient: string;
}): WALLET_API.STRK20_ACTION[] {
  const token = input.token ?? addrSTRK;
  return [
    {
      type: "transfer",
      token: toWalletFelt(token),
      amount: toWalletFelt(input.amount),
      recipient: toWalletFelt(input.recipient),
    },
  ];
}

export function buildCommitmentActions(input: {
  token?: string;
  amount: string;
  recipient: string;
  helper?: string;
  organizationId: string;
  reportId: string;
  encryptedDigest: string;
  reportHash: string;
  authorPublicKey: string;
}): WALLET_API.STRK20_ACTION[] {
  const helper = input.helper ?? canaryCommitmentHelperAddress;
  const token = input.token ?? addrSTRK;
  if (!/^0x[0-9a-f]+$/i.test(helper)) throw new Error("Report commitment helper is not configured.");
  if (!/^0x[0-9a-f]+$/i.test(input.recipient)) throw new Error("Commitment recipient is invalid.");
  if (!/^0x[0-9a-f]+$/i.test(token) || /^0x0+$/i.test(token)) {
    throw new Error("Reward token address is not configured. Set CANARY_REWARD_TOKEN_ADDRESS to a nonzero token.");
  }
  const feltToken = toWalletFelt(token);
  const feltHelper = toWalletFelt(helper);
  const feltAmount = toWalletFelt(input.amount);
  return [
    { type: "withdraw", token: feltToken, amount: feltAmount, recipient: feltHelper },
    { type: "transfer", token: feltToken, amount: "OPEN", recipient: toWalletFelt(input.recipient) },
    {
      type: "invoke",
      contract: feltHelper,
      calldata: [
        feltForText(CANARY_COMMITMENT_DOMAIN),
        feltForText(input.organizationId),
        feltForText(input.reportId),
        feltForText(input.encryptedDigest),
        toWalletFelt(input.reportHash),
        feltForText(input.authorPublicKey),
        feltToken,
        feltAmount,
        "${poolAddress}",
        "${openNoteIds[0]}",
      ],
    },
  ];
}

export function buildPublicationActions(input: {
  token: string;
  amount: string;
  recipient: string;
  helper: string;
  reportId: string;
  releasedArtifactSha256: string;
  authorPublicKey: string;
}): WALLET_API.STRK20_ACTION[] {
  if (!/^0x[0-9a-f]+$/i.test(input.helper) || /^0x0+$/i.test(input.helper)) {
    throw new Error("Publication helper is not configured.");
  }
  if (!/^0x[0-9a-f]+$/i.test(input.recipient) || /^0x0+$/i.test(input.recipient)) {
    throw new Error("Publication recipient is invalid.");
  }
  if (!/^0x[0-9a-f]+$/i.test(input.token) || /^0x0+$/i.test(input.token)) {
    throw new Error("Publication token address is invalid.");
  }
  if (!/^0x[0-9a-f]+$/i.test(input.amount) || /^0x0+$/i.test(input.amount)) {
    throw new Error("Publication amount must be nonzero hexadecimal.");
  }
  const token = toWalletFelt(input.token);
  const amount = toWalletFelt(input.amount);
  const helper = toWalletFelt(input.helper);
  return [
    { type: "withdraw", token, amount, recipient: helper },
    { type: "transfer", token, amount: "OPEN", recipient: toWalletFelt(input.recipient) },
    {
      type: "invoke",
      contract: helper,
      calldata: [...buildPublishAnchorInvoke({
        reportId: input.reportId,
        releasedArtifactSha256: input.releasedArtifactSha256,
        authorPublicKey: input.authorPublicKey,
        token,
        amount,
      })],
    },
  ];
}

interface PublicationWaiter {
  waitForTransaction(transactionHash: string, options?: unknown): Promise<unknown>;
}

export async function submitReportPublication(
  input: {
    account: WalletAccountV6;
    specs: string[];
    chain: string;
    token: string;
    amount: string;
    recipient: string;
    helper: string;
    reportId: string;
    releasedArtifactSha256: string;
    authorPublicKey: string;
    onSubmitted?: (transactionHash: string) => void | Promise<void>;
    onChainRecovery?: () => void;
  },
  waiter?: PublicationWaiter,
  recovery?: {
    eventSource?: CommitmentEventSource;
    intervalMs?: number;
    timeoutMs?: number;
  },
): Promise<string> {
  const gate = walletGate({
    account: input.account,
    specs: input.specs,
    chain: input.chain,
    requiredAddress: input.helper,
  });
  if (!gate.ready) throw new Strk20ActionError("submission_failed", gate.message);

  let actions: WALLET_API.STRK20_ACTION[];
  try {
    actions = buildPublicationActions(input);
  } catch (error) {
    throw new Strk20ActionError(
      "submission_failed",
      error instanceof Error ? error.message : "Publication action configuration is invalid.",
    );
  }
  // The wallet promise can be lost while STRK20 proving finishes and the
  // transaction still lands, consuming the one-time report id hash. Watch the
  // helper's ReportPublished event for this report id alongside the wallet
  // response and accept whichever signal arrives first; only report an unknown
  // submission after event recovery also comes up empty.
  let settled = false;
  const eventRecovery = waitForReportPublished(
    recovery?.eventSource
      ?? (myFrontendProviders[gate.providerIndex] as unknown as CommitmentEventSource),
    {
      helper: input.helper,
      reportIdHash: feltForText(input.reportId),
      intervalMs: recovery?.intervalMs,
      timeoutMs: recovery?.timeoutMs,
      isSettled: () => settled,
    },
  );
  let transactionHash: string;
  try {
    transactionHash = await new Promise<string>((resolve, reject) => {
      input.account.strk20InvokeTransaction(actions).then(
        (result) => resolve(result.transaction_hash),
        (error) => {
          const classified = classifyWalletError(error);
          if (classified.code !== "submission_failed") {
            reject(classified);
            return;
          }
          if (walletReportsNotSubmitted(error)) {
            reject(new Strk20ActionError(
              "known_not_submitted",
              "The wallet rejected this request before submitting anything. Fix the request and retry safely.",
            ));
            return;
          }
          input.onChainRecovery?.();
          eventRecovery.then((recovered) => {
            if (recovered === null) {
              reject(new Strk20ActionError(
                "submission_unknown",
                "The wallet response ended before a transaction hash was returned. Reconcile the wallet or chain before retrying.",
              ));
            } else {
              resolve(recovered);
            }
          }, reject);
        },
      );
      eventRecovery.then((recovered) => {
        if (recovered !== null) resolve(recovered);
      }, () => {});
    });
  } finally {
    settled = true;
  }
  try {
    await input.onSubmitted?.(transactionHash);
  } catch (error) {
    throw new Strk20ActionError(
      "confirmation_delayed",
      error instanceof Error
        ? error.message
        : "The publication was submitted, but browser recovery could not be updated.",
      transactionHash,
    );
  }

  try {
    const receipt: unknown = await (
      waiter ?? myFrontendProviders[gate.providerIndex]
    ).waitForTransaction(transactionHash, { retries: 120, retryInterval: 3000 });
    const receiptObject = objectValue(receipt);
    const value = objectValue(receiptObject?.value) ?? receiptObject;
    if (value?.execution_status === "REVERTED") {
      throw new Strk20ActionError(
        "reverted",
        "The publication anchor reverted on Starknet.",
        transactionHash,
      );
    }
  } catch (error) {
    if (error instanceof Strk20ActionError) throw error;
    throw new Strk20ActionError(
      "confirmation_delayed",
      "The publication anchor was submitted but confirmation is delayed.",
      transactionHash,
    );
  }
  return transactionHash;
}

export async function submitReportCommitment(input: {
  account: WalletAccountV6;
  specs: string[];
  chain: string;
  token?: string;
  recipient: string;
  helper: string;
  organizationId: string;
  reportId: string;
  encryptedDigest: string;
  reportHash: string;
  authorPublicKey: string;
  onSubmitted?: (transactionHash: string) => void;
}): Promise<string> {
  const gate = walletGate({
    account: input.account,
    specs: input.specs,
    chain: input.chain,
    requiredAddress: input.helper,
  });
  if (!gate.ready) throw new Strk20ActionError("submission_failed", gate.message);
  let transactionHash: string;
  try {
    const actions = buildCommitmentActions({
      token: input.token,
      amount: CANARY_COMMITMENT_AMOUNT_BASE_UNITS,
      recipient: input.recipient,
      helper: input.helper,
      organizationId: input.organizationId,
      reportId: input.reportId,
      encryptedDigest: input.encryptedDigest,
      reportHash: input.reportHash,
      authorPublicKey: input.authorPublicKey,
    });
    // The wallet promise can be lost while the STRK20 prover finishes and the
    // transaction still lands, so also watch the helper's CommitmentRecorded
    // event for this report id and accept whichever signal arrives first.
    let settled = false;
    const walletSubmission = input.account
      .strk20InvokeTransaction(actions)
      .then((result) => result.transaction_hash);
    const eventRecovery = waitForCommitmentRecorded(
      myFrontendProviders[gate.providerIndex] as unknown as CommitmentEventSource,
      {
        helper: input.helper,
        reportIdHash: feltForText(input.reportId),
        isSettled: () => settled,
      },
    ).then((recovered) => recovered ?? walletSubmission);
    try {
      transactionHash = await Promise.race([walletSubmission, eventRecovery]);
    } finally {
      settled = true;
    }
    input.onSubmitted?.(transactionHash);
  } catch (error) {
    throw classifyWalletError(error);
  }
  try {
    const receipt: any = await myFrontendProviders[gate.providerIndex].waitForTransaction(
      transactionHash,
      { retries: 120, retryInterval: 3000 },
    );
    const value = receipt?.value ?? receipt;
    if (value?.execution_status === "REVERTED") {
      throw new Strk20ActionError(
        "reverted",
        "The report commitment reverted on Starknet.",
        transactionHash,
      );
    }
  } catch (error) {
    if (error instanceof Strk20ActionError) throw error;
    throw new Strk20ActionError(
      "confirmation_delayed",
      "The report commitment was submitted but confirmation is delayed. No ciphertext was posted.",
      transactionHash,
    );
  }
  return transactionHash;
}

export async function signVote(
  account: WalletAccountV6,
  input: { postId: string; direction: "up" | "down"; intentId: string },
) {
  const typedData: TypedData = {
    domain: {
      name: "Canary",
      version: "1",
      chainId: "SN_SEPOLIA",
      revision: "1",
    },
    primaryType: "Vote",
    types: {
      StarknetDomain: [
        { name: "name", type: "shortstring" },
        { name: "version", type: "shortstring" },
        { name: "chainId", type: "shortstring" },
        { name: "revision", type: "shortstring" },
      ],
      Vote: [
        { name: "postId", type: "string" },
        { name: "direction", type: "shortstring" },
        { name: "intentId", type: "string" },
      ],
    },
    message: {
      postId: input.postId,
      direction: input.direction,
      intentId: input.intentId,
    },
  };
  return account.signMessage(typedData);
}

export function amountToBaseUnits(amount: string, decimals: number): string {
  const [wholeRaw, fractionRaw = ""] = amount.trim().split(".");
  if (!/^\d+$/.test(wholeRaw) || !/^\d*$/.test(fractionRaw) || fractionRaw.length > decimals) {
    throw new Error(`Enter a valid amount with at most ${decimals} decimal places.`);
  }
  const value = BigInt(wholeRaw) * 10n ** BigInt(decimals) + BigInt(fractionRaw.padEnd(decimals, "0"));
  if (value <= 0n) throw new Error("Amount must be greater than zero.");
  return num.toHex(value);
}
