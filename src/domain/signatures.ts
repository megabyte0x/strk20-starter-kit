import { ec } from "starknet";
import type { StarkSignature } from "./types";

export function verifyStarkSignature(
  publicKey: string,
  messageHash: string,
  signature: StarkSignature,
): boolean {
  try {
    const starkSignature = new ec.starkCurve.Signature(
      BigInt(signature.r),
      BigInt(signature.s),
    );
    const keyBody = publicKey.replace(/^0x/i, "");
    const candidates = keyBody.length <= 64
      ? [`02${keyBody.padStart(64, "0")}`, `03${keyBody.padStart(64, "0")}`]
      : [publicKey];
    return candidates.some((candidate) =>
      ec.starkCurve.verify(starkSignature, messageHash, candidate),
    );
  } catch {
    return false;
  }
}
