import path from "node:path";
import type { CommitmentRuntimeConfig } from "@/contracts/canaryCommitment";
import type { Organization } from "@/domain/types";
import {
  DemoCommitmentVerifier,
  DemoStrk20Reconciler,
  DemoWalletVoteVerifier,
  HttpCommitmentVerifier,
  HttpStrk20Reconciler,
  HttpWalletVoteVerifier,
} from "./adapters";
import { CanaryService } from "./canary-service";
import { LocalContentAddressedStore } from "./content-store";
import { FileRepository } from "./file-repository";
import type { ChainCommitmentVerifier, ContentStore, Strk20Reconciler, WalletVoteVerifier } from "./ports";

export interface CanaryServiceFactoryOptions {
  dataDirectory: string;
  organization: Organization;
  serverSecret: string;
  chainId: string;
  commitmentConfig: CommitmentRuntimeConfig;
  commitmentVerifier: ChainCommitmentVerifier;
  reconciler: Strk20Reconciler;
  walletVoteVerifier: WalletVoteVerifier;
  contentStore?: ContentStore;
  now?: () => Date;
  signatureVerifier?: ConstructorParameters<typeof CanaryService>[0]["signatureVerifier"];
}

export function createCanaryService(options: CanaryServiceFactoryOptions): CanaryService {
  const repository = new FileRepository(
    path.join(options.dataDirectory, "canary.json"),
    options.organization,
  );
  return new CanaryService({
    repository,
    contentStore: options.contentStore ?? new LocalContentAddressedStore(path.join(options.dataDirectory, "cas")),
    commitmentVerifier: options.commitmentVerifier,
    reconciler: options.reconciler,
    walletVoteVerifier: options.walletVoteVerifier,
    serverSecret: options.serverSecret,
    chainId: options.chainId,
    commitmentConfig: options.commitmentConfig,
    now: options.now,
    signatureVerifier: options.signatureVerifier,
  });
}

let service: CanaryService | undefined;

export function canaryRuntimeMode(): "demo" | "service" {
  return process.env.CANARY_DEMO_MODE === "true" ? "demo" : "service";
}

function configuredCommitmentConfig(organization: Organization, demoMode: boolean): CommitmentRuntimeConfig {
  const chainId = process.env.CANARY_CHAIN_ID ?? "SN_SEPOLIA";
  if (chainId !== "SN_SEPOLIA") throw new Error("Canary real commitments require CANARY_CHAIN_ID=SN_SEPOLIA");
  const config: CommitmentRuntimeConfig = {
    chainId,
    helperAddress: process.env.CANARY_COMMITMENT_HELPER_ADDRESS
      ?? process.env.NEXT_PUBLIC_CANARY_COMMITMENT_HELPER_ADDRESS
      ?? "0x0",
    tokenAddress: process.env.CANARY_COMMITMENT_TOKEN_ADDRESS ?? organization.rewardTokenAddress,
    amount: process.env.CANARY_COMMITMENT_AMOUNT_BASE_UNITS ?? "0x1",
  };
  const nonzeroHex = (value: string) => /^0x[0-9a-f]+$/i.test(value) && BigInt(value) !== 0n;
  if (!demoMode && !nonzeroHex(config.helperAddress)) {
    throw new Error("CANARY_COMMITMENT_HELPER_ADDRESS is required for real commitments");
  }
  if (!demoMode && !nonzeroHex(config.tokenAddress)) {
    throw new Error("CANARY_COMMITMENT_TOKEN_ADDRESS is required for real commitments");
  }
  if (!demoMode && (!/^0x[0-9a-f]+$/i.test(config.amount) || config.amount === "0x0")) {
    throw new Error("CANARY_COMMITMENT_AMOUNT_BASE_UNITS must be a nonzero hexadecimal amount");
  }
  return config;
}

export function getCanaryService(): CanaryService {
  if (service) return service;
  const demoMode = canaryRuntimeMode() === "demo";
  const serverSecret = process.env.CANARY_SERVER_SECRET;
  if (!serverSecret) {
    throw new Error("CANARY_SERVER_SECRET is required");
  }
  const createdAt = "2026-07-25T00:00:00.000Z";
  const organization: Organization = {
    id: process.env.CANARY_ORGANIZATION_ID ?? "canary-demo-org",
    name: process.env.CANARY_ORGANIZATION_NAME ?? "Canary Demo Organization",
    slug: process.env.CANARY_ORGANIZATION_SLUG ?? "canary-demo",
    encryptionPublicKey:
      process.env.CANARY_ORGANIZATION_ENCRYPTION_PUBLIC_KEY ??
      '{"kty":"RSA","n":"rqtv4e1wUzv-ioWDQPr3S7zLOB2_nQoM5WRJU0fggzQyJXtOgUWmbWWmBY8aEEyttLobD__9PcHtOl8JShq-FQFB99_gpFGRE2Ic3ONYOIT1miMhi12r850nikyTNII-K_HEXhiFZYrh7SL2XdyufWI23mHqVr1f054yB79b50OM7TaYgNTFcXOAKJApUkdTNBCxwSxD8Scd4qq1-tz7_NIXjZUgNDot5ZwI8gDC8FYPxQxuO8MVc2WEFoGzOq88N4UYCvJil0fEpp5z-S7LPBDnDowWZHHIecxVm-YVEfOvv6R2v5Gp-_bf_efyd81GNTAaxvbJe2GAgJgnGl6PSQ","e":"AQAB"}',
    rewardTokenAddress: process.env.CANARY_REWARD_TOKEN_ADDRESS ?? "0x0",
    rewardTokenSymbol: process.env.CANARY_REWARD_TOKEN_SYMBOL ?? "TOKEN",
    minimumTip: process.env.CANARY_MINIMUM_TIP ?? "1000000",
    active: true,
    createdAt,
  };
  service = createCanaryService({
    dataDirectory: path.resolve(process.env.CANARY_DATA_DIR ?? ".canary/data"),
    organization,
    serverSecret,
    chainId: process.env.CANARY_CHAIN_ID ?? "SN_SEPOLIA",
    commitmentConfig: configuredCommitmentConfig(organization, demoMode),
    commitmentVerifier: demoMode
      ? new DemoCommitmentVerifier()
      : new HttpCommitmentVerifier(process.env.CANARY_CHAIN_VERIFIER_URL),
    reconciler: demoMode
      ? new DemoStrk20Reconciler()
      : new HttpStrk20Reconciler(process.env.CANARY_STRK20_RECONCILER_URL),
    walletVoteVerifier: demoMode
      ? new DemoWalletVoteVerifier()
      : new HttpWalletVoteVerifier(process.env.CANARY_WALLET_VOTE_VERIFIER_URL),
  });
  return service;
}

export function resetCanaryServiceForTests(): void {
  service = undefined;
}
