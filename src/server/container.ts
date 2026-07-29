import path from "node:path";
import type { CommitmentRuntimeConfig } from "@/contracts/canaryCommitment";
import type { Organization } from "@/domain/types";
import { RpcProvider, validateAndParseAddress } from "starknet";
import {
  DemoCommitmentVerifier,
  DemoStrk20Reconciler,
  DemoWalletVoteVerifier,
  HttpCommitmentVerifier,
  HttpStrk20Reconciler,
  HttpWalletVoteVerifier,
} from "./adapters";
import { CanaryService, type AvailabilityRuntimeConfig } from "./canary-service";
import { LocalContentAddressedStore } from "./content-store";
import { FileRepository } from "./file-repository";
import { LazyVerifiedFinalizedSignalReader } from "./finalized-batches";
import { KuboReplicationTarget } from "./ipfs-store";
import type {
  ChainCommitmentVerifier,
  ContentStore,
  FinalizedSignalReader,
  PublicationAnchorVerifier,
  Strk20Reconciler,
  WalletVoteVerifier,
} from "./ports";
import {
  DemoPublicationAnchorVerifier,
  StarknetPublicationAnchorVerifier,
} from "./publication-anchor";
import { ReplicatingContentStore } from "./replicating-store";

export type AvailabilityRuntimeMode = AvailabilityRuntimeConfig["mode"];

export interface AvailabilityEnvironment {
  CANARY_PUBLICATION_HELPER_ADDRESS?: string;
  NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS?: string;
}

interface ContentStoreSelectionOptions {
  dataDirectory: string;
  ipfsApiUrl?: string;
  contentStore?: ContentStore;
}

export interface CanaryServiceFactoryOptions {
  dataDirectory: string;
  organization: Organization;
  serverSecret: string;
  chainId: string;
  commitmentConfig: CommitmentRuntimeConfig;
  availabilityConfig: AvailabilityRuntimeConfig;
  commitmentVerifier: ChainCommitmentVerifier;
  reconciler: Strk20Reconciler;
  walletVoteVerifier: WalletVoteVerifier;
  contentStore?: ContentStore;
  ipfsApiUrl?: string;
  rpcUrl?: string;
  publicationAnchorVerifier?: PublicationAnchorVerifier;
  finalizedSignalReader?: FinalizedSignalReader;
  now?: () => Date;
  signatureVerifier?: ConstructorParameters<typeof CanaryService>[0]["signatureVerifier"];
}

function normalizePublicationHelperAddress(value: string | undefined, name: string): string {
  if (!value) throw new Error(`${name} is required`);
  if (!/^0x[0-9a-f]+$/i.test(value)) {
    throw new Error(`${name} must be a nonzero Starknet hexadecimal address`);
  }

  let normalized: string;
  try {
    normalized = validateAndParseAddress(value);
  } catch {
    throw new Error(`${name} must be a nonzero Starknet hexadecimal address`);
  }
  if (BigInt(normalized) === 0n) {
    throw new Error(`${name} must be a nonzero Starknet hexadecimal address`);
  }
  return normalized;
}

export function buildAvailabilityRuntimeConfig(
  mode: AvailabilityRuntimeMode,
  environment: AvailabilityEnvironment,
): AvailabilityRuntimeConfig {
  const serverValue = environment.CANARY_PUBLICATION_HELPER_ADDRESS;
  const browserValue = environment.NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS;

  if (mode === "demo" && !serverValue && !browserValue) return { mode };

  const serverAddress = serverValue
    ? normalizePublicationHelperAddress(serverValue, "CANARY_PUBLICATION_HELPER_ADDRESS")
    : undefined;
  const browserAddress = browserValue
    ? normalizePublicationHelperAddress(
        browserValue,
        "NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS",
      )
    : undefined;

  if (mode === "real" && !serverAddress) {
    throw new Error("CANARY_PUBLICATION_HELPER_ADDRESS is required");
  }
  if (mode === "real" && !browserAddress) {
    throw new Error("NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS is required");
  }
  if (serverAddress && browserAddress && serverAddress !== browserAddress) {
    throw new Error("Server and browser publication helper addresses must match");
  }

  if (mode === "real") {
    return { mode, publicationHelperAddress: serverAddress! };
  }
  return { mode, publicationHelperAddress: serverAddress ?? browserAddress };
}

export function selectContentStore(options: ContentStoreSelectionOptions): ContentStore {
  if (options.contentStore) return options.contentStore;
  const rootDirectory = path.join(options.dataDirectory, "cas");
  const ipfsApiUrl = options.ipfsApiUrl?.trim();
  if (!ipfsApiUrl) return new LocalContentAddressedStore(rootDirectory);
  return new ReplicatingContentStore(rootDirectory, new KuboReplicationTarget(ipfsApiUrl));
}

export function createCanaryService(options: CanaryServiceFactoryOptions): CanaryService {
  const repository = new FileRepository(
    path.join(options.dataDirectory, "canary.json"),
    options.organization,
  );
  let provider: RpcProvider | undefined;
  const rpcProvider = () => {
    if (provider) return provider;
    const rpcUrl = options.rpcUrl?.trim();
    if (!rpcUrl) throw new Error("CANARY_SERVER_RPC_URL is required in real availability mode");
    provider = new RpcProvider({ nodeUrl: rpcUrl });
    return provider;
  };
  const publicationAnchorVerifier = options.publicationAnchorVerifier ??
    (options.availabilityConfig.mode === "demo"
      ? new DemoPublicationAnchorVerifier()
      : new StarknetPublicationAnchorVerifier(rpcProvider()));
  let finalizedSignalReader = options.finalizedSignalReader;
  if (!finalizedSignalReader) {
    if (options.availabilityConfig.mode === "demo") {
      finalizedSignalReader = { async latest() { return null; } };
    } else {
      const helperAddress = options.availabilityConfig.publicationHelperAddress;
      finalizedSignalReader = new LazyVerifiedFinalizedSignalReader(
        options.dataDirectory,
        helperAddress,
        async () => {
          const result = await rpcProvider().callContract({
            contractAddress: helperAddress,
            entrypoint: "get_operator_attestation_public_key",
            calldata: [],
          });
          if (result.length !== 1 || typeof result[0] !== "string") {
            throw new Error("Malformed publication helper operator key response");
          }
          return result[0];
        },
      );
    }
  }
  return new CanaryService({
    repository,
    contentStore: selectContentStore(options),
    commitmentVerifier: options.commitmentVerifier,
    reconciler: options.reconciler,
    walletVoteVerifier: options.walletVoteVerifier,
    serverSecret: options.serverSecret,
    chainId: options.chainId,
    commitmentConfig: options.commitmentConfig,
    availabilityConfig: options.availabilityConfig,
    publicationAnchorVerifier,
    finalizedSignalReader,
    now: options.now,
    signatureVerifier: options.signatureVerifier,
  });
}

let service: CanaryService | undefined;

export function canaryRuntimeMode(): AvailabilityRuntimeMode {
  return process.env.CANARY_DEMO_MODE === "true" ? "demo" : "real";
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
  const availabilityConfig = buildAvailabilityRuntimeConfig(
    demoMode ? "demo" : "real",
    {
      CANARY_PUBLICATION_HELPER_ADDRESS:
        process.env.CANARY_PUBLICATION_HELPER_ADDRESS,
      NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS:
        process.env.NEXT_PUBLIC_CANARY_PUBLICATION_HELPER_ADDRESS,
    },
  );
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
    availabilityConfig,
    commitmentVerifier: demoMode
      ? new DemoCommitmentVerifier()
      : new HttpCommitmentVerifier(process.env.CANARY_CHAIN_VERIFIER_URL),
    reconciler: demoMode
      ? new DemoStrk20Reconciler()
      : new HttpStrk20Reconciler(process.env.CANARY_STRK20_RECONCILER_URL),
    walletVoteVerifier: demoMode
      ? new DemoWalletVoteVerifier()
      : new HttpWalletVoteVerifier(process.env.CANARY_WALLET_VOTE_VERIFIER_URL),
    ipfsApiUrl: process.env.CANARY_IPFS_API_URL,
    rpcUrl: process.env.CANARY_SERVER_RPC_URL,
  });
  return service;
}

export function resetCanaryServiceForTests(): void {
  service = undefined;
}
