import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  canonicalBytes,
  canonicalJson,
  sha256Hex,
  sha256HexBytes,
} from "@/domain/canonical";
import {
  isReleasedReportArtifactStructure,
  isSignedSignalBatchArtifactStructure,
} from "@/domain/availability";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type {
  CiphertextEnvelope,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
} from "@/domain/types";
import type { ContentStore } from "./ports";

export class LocalContentAddressedStore implements ContentStore {
  constructor(private readonly rootDirectory: string) {}

  async putEncryptedEnvelope(envelope: CiphertextEnvelope): Promise<{ cid: string }> {
    return this.putBytes(
      "encrypted",
      sha256Hex(envelope),
      new TextEncoder().encode(`${canonicalJson(envelope)}\n`),
    );
  }

  async putPublicPackage(value: unknown): Promise<{ cid: string }> {
    const bytes = canonicalBytes(value);
    return this.putBytes("public", sha256HexBytes(bytes), bytes);
  }

  async putPublicArtifact(
    artifact: ReleasedReportArtifact | SignedSignalBatchArtifact,
  ): Promise<{ cid: string }> {
    if (
      !isReleasedReportArtifactStructure(artifact) &&
      !isSignedSignalBatchArtifactStructure(artifact)
    ) {
      throw new TypeError("Invalid public availability artifact");
    }
    const bytes = canonicalBytes(artifact);
    const digest = sha256HexBytes(bytes);
    await this.putBytes("public", digest, bytes);
    return { cid: cidV1FromSha256Hex(digest) };
  }

  private async putBytes(
    namespace: "encrypted" | "public",
    digest: string,
    bytes: Uint8Array,
  ) {
    const digestWithoutPrefix = digest.slice(2);
    const cid = `sha256-${digestWithoutPrefix}`;
    const directory = path.join(this.rootDirectory, namespace);
    await mkdir(directory, { recursive: true });
    const storedPath = path.join(directory, `${cid}.json`);
    try {
      await writeFile(storedPath, bytes, {
        mode: 0o600,
        flag: "wx",
      });
    } catch (error) {
      if (!(error instanceof Error) || !("code" in error) || error.code !== "EEXIST") {
        throw error;
      }

      let existingBytes: Uint8Array;
      try {
        existingBytes = new Uint8Array(await readFile(storedPath));
      } catch (readError) {
        throw new Error(`Content-addressed file integrity check failed for ${cid}`, {
          cause: readError,
        });
      }

      const matches =
        existingBytes.length === bytes.length &&
        existingBytes.every((byte, index) => byte === bytes[index]);
      if (!matches) {
        throw new Error(`Content-addressed file integrity mismatch for ${cid}`);
      }
    }
    return { cid };
  }
}
