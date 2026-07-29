import { createHash } from "node:crypto";
import { hash } from "starknet";

function normalize(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(normalize);
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .filter(([, entry]) => entry !== undefined)
        .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
        .map(([key, entry]) => [key, normalize(entry)]),
    );
  }
  return value;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(normalize(value));
}

export function canonicalBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalJson(value));
}

export function sha256HexBytes(bytes: Uint8Array): string {
  return `0x${createHash("sha256").update(bytes).digest("hex")}`;
}

export function sha256Hex(value: unknown): string {
  return sha256HexBytes(canonicalBytes(value));
}

export function starkMessageHash(value: unknown): string {
  return `0x${hash.starknetKeccak(canonicalJson(value)).toString(16)}`;
}

export function publishAuthorizationPayload(input: {
  reportId: string;
  reportHash: string;
  publicPackageHash: string;
}) {
  return {
    action: "canary-public-release",
    version: 1,
    ...input,
  } as const;
}

export function walletVoteTypedData(input: {
  postId: string;
  direction: "up" | "down" | "none";
  intentId: string;
  chainId: string;
}) {
  return {
    domain: {
      name: "Canary",
      version: "1",
      chainId: input.chainId,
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
  } as const;
}
