import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { canonicalJson, sha256Hex } from "@/domain/canonical";
import type { CiphertextEnvelope } from "@/domain/types";
import type { ContentStore } from "./ports";

export class LocalContentAddressedStore implements ContentStore {
  constructor(private readonly rootDirectory: string) {}

  async putEncryptedEnvelope(envelope: CiphertextEnvelope): Promise<{ cid: string }> {
    return this.put("encrypted", envelope);
  }

  async putPublicPackage(value: unknown): Promise<{ cid: string }> {
    return this.put("public", value);
  }

  private async put(namespace: "encrypted" | "public", value: unknown) {
    const digest = sha256Hex(value).slice(2);
    const cid = `sha256-${digest}`;
    const directory = path.join(this.rootDirectory, namespace);
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, `${cid}.json`), `${canonicalJson(value)}\n`, {
      encoding: "utf8",
      mode: 0o600,
      flag: "wx",
    }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== "EEXIST") throw error;
    });
    return { cid };
  }
}
