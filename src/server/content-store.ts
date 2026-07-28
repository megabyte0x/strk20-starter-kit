import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  canonicalBytes,
  canonicalJson,
  sha256Hex,
  sha256HexBytes,
} from "@/domain/canonical";
import type { CiphertextEnvelope } from "@/domain/types";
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

  private async putBytes(
    namespace: "encrypted" | "public",
    digest: string,
    bytes: Uint8Array,
  ) {
    const digestWithoutPrefix = digest.slice(2);
    const cid = `sha256-${digestWithoutPrefix}`;
    const directory = path.join(this.rootDirectory, namespace);
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, `${cid}.json`), bytes, {
      mode: 0o600,
      flag: "wx",
    }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "EEXIST") throw error;
    });
    return { cid };
  }
}
