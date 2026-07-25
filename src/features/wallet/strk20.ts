import type { TypedData, WALLET_API } from "@starknet-io/types-js";
import { constants as snConstants, hash, num } from "starknet";
import type { WalletAccountV6 } from "starknet";
import {
  addrSTRK,
  canaryCommitmentHelperAddress,
  myFrontendProviders,
} from "@/utils/constants";

export type WalletGateCode =
  | "not_connected"
  | "unsupported_wallet"
  | "wrong_network"
  | "missing_config";

export type WalletGate =
  | { ready: true; providerIndex: 0 | 2; network: "MAINNET" | "SEPOLIA" }
  | { ready: false; code: WalletGateCode; message: string };

export type Strk20FailureCode =
  | "rejected"
  | "screening_declined"
  | "insufficient_private_balance"
  | "proof_failed"
  | "submission_failed"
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
  const providerIndex =
    input.chain === snConstants.StarknetChainId.SN_MAIN
      ? 0
      : input.chain === snConstants.StarknetChainId.SN_SEPOLIA
        ? 2
        : undefined;
  if (providerIndex === undefined) {
    return {
      ready: false,
      code: "wrong_network",
      message: "Switch the wallet to Starknet Mainnet or Sepolia.",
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
    network: providerIndex === 0 ? "MAINNET" : "SEPOLIA",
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
    const result = await input.account.strk20InvokeTransaction([
      { type: "transfer", token, amount: input.amount, recipient: input.recipient },
    ]);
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
  if (!/^0x[0-9a-f]+$/i.test(helper)) throw new Error("Report commitment helper is not configured.");
  if (!/^0x[0-9a-f]+$/i.test(input.recipient)) throw new Error("Commitment recipient is invalid.");
  const feltForText = (value: string) => num.toHex(hash.starknetKeccak(value));
  return [
    { type: "withdraw", token: input.token ?? addrSTRK, amount: input.amount, recipient: helper },
    { type: "transfer", token: input.token ?? addrSTRK, amount: "OPEN", recipient: input.recipient },
    {
      type: "invoke",
      contract: helper,
      calldata: [
        feltForText("CANARY_REPORT_COMMITMENT_V1"),
        feltForText(input.organizationId),
        feltForText(input.reportId),
        feltForText(input.encryptedDigest),
        input.reportHash,
        feltForText(input.authorPublicKey),
        "${poolAddress}",
        "${openNoteIds[0]}",
      ],
    },
  ];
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
      amount: "0x1",
      recipient: input.recipient,
      helper: input.helper,
      organizationId: input.organizationId,
      reportId: input.reportId,
      encryptedDigest: input.encryptedDigest,
      reportHash: input.reportHash,
      authorPublicKey: input.authorPublicKey,
    });
    const result = await input.account.strk20InvokeTransaction(actions);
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
  input: { postId: string; direction: "up" | "down"; intentId: string; chain: string },
) {
  const chainId =
    input.chain === snConstants.StarknetChainId.SN_MAIN ? "SN_MAIN" : "SN_SEPOLIA";
  const typedData: TypedData = {
    domain: {
      name: "Canary",
      version: "1",
      chainId,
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
