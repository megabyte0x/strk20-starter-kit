import { sha256HexBytes } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type { ReplicationTarget } from "./ports";

const KUBO_ADD_PATH =
  "/api/v0/add?cid-version=1&raw-leaves=true&hash=sha2-256&pin=true";

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "unknown error";
}

export class KuboReplicationTarget implements ReplicationTarget {
  private readonly addUrl: string;

  constructor(
    apiUrl: string,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
  ) {
    this.addUrl = `${apiUrl.replace(/\/+$/, "")}${KUBO_ADD_PATH}`;
  }

  async putBytes(bytes: Uint8Array): Promise<{ cid: string }> {
    const formData = new FormData();
    formData.set(
      "file",
      new Blob([Uint8Array.from(bytes)], { type: "application/octet-stream" }),
      "artifact.json",
    );

    let response: Response;
    try {
      response = await this.fetchImpl(this.addUrl, {
        method: "POST",
        body: formData,
      });
    } catch (error) {
      throw new Error(`Kubo request failed: ${errorMessage(error)}`, { cause: error });
    }

    if (!response.ok) {
      throw new Error(`Kubo request failed with HTTP ${response.status}`);
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch (error) {
      throw new Error("Malformed Kubo response", { cause: error });
    }

    if (
      typeof payload !== "object" ||
      payload === null ||
      !("Hash" in payload) ||
      typeof payload.Hash !== "string" ||
      payload.Hash.length === 0
    ) {
      throw new Error("Malformed Kubo response");
    }

    const expectedCid = cidV1FromSha256Hex(sha256HexBytes(bytes));
    if (payload.Hash !== expectedCid) {
      throw new Error(`Kubo CID mismatch: expected ${expectedCid}, received ${payload.Hash}`);
    }

    return { cid: payload.Hash };
  }
}
