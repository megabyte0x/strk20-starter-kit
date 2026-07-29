import { sha256HexBytes } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type { ReplicationTarget } from "./ports";

const KUBO_BLOCK_PUT_PATH =
  "/api/v0/block/put?cid-codec=raw&mhtype=sha2-256&mhlen=-1&pin=true&allow-big-block=false";

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "unknown error";
}

export class KuboReplicationTarget implements ReplicationTarget {
  private readonly blockPutUrl: string;

  constructor(
    apiUrl: string,
    private readonly fetchImpl: typeof fetch = globalThis.fetch,
  ) {
    this.blockPutUrl = `${apiUrl.replace(/\/+$/, "")}${KUBO_BLOCK_PUT_PATH}`;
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
      response = await this.fetchImpl(this.blockPutUrl, {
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
      !("Key" in payload) ||
      typeof payload.Key !== "string" ||
      payload.Key.length === 0
    ) {
      throw new Error("Malformed Kubo response");
    }

    const expectedCid = cidV1FromSha256Hex(sha256HexBytes(bytes));
    if (payload.Key !== expectedCid) {
      throw new Error(`Kubo CID mismatch: expected ${expectedCid}, received ${payload.Key}`);
    }

    return { cid: payload.Key };
  }
}
