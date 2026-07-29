import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  isReleasedReportArtifactStructure,
  isSignedSignalBatchArtifactStructure,
} from "@/domain/availability";
import { canonicalBytes, sha256HexBytes } from "@/domain/canonical";
import { cidV1FromSha256Hex } from "@/domain/cid";
import type {
  CiphertextEnvelope,
  ReleasedReportArtifact,
  SignedSignalBatchArtifact,
} from "@/domain/types";
import { LocalContentAddressedStore } from "./content-store";
import type { ContentStore, ReplicationTarget } from "./ports";

type PublicArtifact = ReleasedReportArtifact | SignedSignalBatchArtifact;
type ReplicationState = "pending" | "replicated" | "failed";

export interface ReplicationLedgerEntry {
  state: ReplicationState;
  attempts: number;
  lastError?: string;
  updatedAt: string;
  cid: string;
}

type ReplicationLedger = Record<string, ReplicationLedgerEntry>;

const SHA256_DIGEST = /^0x[0-9a-f]{64}$/;
const CANONICAL_TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const REQUIRED_LEDGER_FIELDS = ["state", "attempts", "updatedAt", "cid"] as const;
const ALLOWED_LEDGER_FIELDS = [...REQUIRED_LEDGER_FIELDS, "lastError"] as const;
const PROCESS_LEDGER_QUEUES = new Map<string, Promise<void>>();

function serializedLedgerOperation<T>(
  ledgerPath: string,
  operation: () => Promise<T>,
): Promise<T> {
  const key = path.normalize(path.resolve(ledgerPath));
  const predecessor = PROCESS_LEDGER_QUEUES.get(key) ?? Promise.resolve();
  const run = predecessor.then(operation);
  const tail = run.then(
    () => undefined,
    () => undefined,
  );
  PROCESS_LEDGER_QUEUES.set(key, tail);

  return run.finally(() => {
    if (PROCESS_LEDGER_QUEUES.get(key) === tail) {
      PROCESS_LEDGER_QUEUES.delete(key);
    }
  });
}

function isPublicArtifact(value: unknown): value is PublicArtifact {
  try {
    return (
      isReleasedReportArtifactStructure(value) ||
      isSignedSignalBatchArtifactStructure(value)
    );
  } catch {
    return false;
  }
}

function assertPublicArtifact(value: unknown): asserts value is PublicArtifact {
  if (!isPublicArtifact(value)) {
    throw new TypeError("Invalid public availability artifact");
  }
}

function exactBytes(left: Uint8Array, right: Uint8Array): boolean {
  return (
    left.length === right.length && left.every((byte, index) => byte === right[index])
  );
}

function exactLedgerEntry(value: unknown, digest: string): value is ReplicationLedgerEntry {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const keys = Reflect.ownKeys(value);
  const allowed = new Set<string>(ALLOWED_LEDGER_FIELDS);
  if (
    !REQUIRED_LEDGER_FIELDS.every((field) => Object.hasOwn(value, field)) ||
    !keys.every(
      (key) =>
        typeof key === "string" &&
        allowed.has(key) &&
        Object.prototype.propertyIsEnumerable.call(value, key),
    )
  ) {
    return false;
  }

  const entry = value as Record<string, unknown>;
  if (
    (entry.state !== "pending" &&
      entry.state !== "replicated" &&
      entry.state !== "failed") ||
    typeof entry.attempts !== "number" ||
    !Number.isSafeInteger(entry.attempts) ||
    entry.attempts < 1 ||
    typeof entry.updatedAt !== "string" ||
    !CANONICAL_TIMESTAMP.test(entry.updatedAt) ||
    Number.isNaN(Date.parse(entry.updatedAt)) ||
    new Date(entry.updatedAt).toISOString() !== entry.updatedAt ||
    typeof entry.cid !== "string" ||
    entry.cid !== cidV1FromSha256Hex(digest)
  ) {
    return false;
  }

  const hasLastError = Object.hasOwn(entry, "lastError");
  if (
    (entry.state === "failed" &&
      (!hasLastError || typeof entry.lastError !== "string" || entry.lastError.length === 0)) ||
    (entry.state !== "failed" && hasLastError)
  ) {
    return false;
  }
  return true;
}

function parseLedger(raw: string): ReplicationLedger {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new Error("Malformed replication ledger");
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Malformed replication ledger");
  }

  const ledger: ReplicationLedger = {};
  for (const key of Reflect.ownKeys(value)) {
    if (
      typeof key !== "string" ||
      !SHA256_DIGEST.test(key) ||
      !Object.prototype.propertyIsEnumerable.call(value, key)
    ) {
      throw new Error("Malformed replication ledger");
    }
    const entry = (value as Record<string, unknown>)[key];
    if (!exactLedgerEntry(entry, key)) {
      throw new Error("Malformed replication ledger");
    }
    ledger[key] = { ...entry };
  }
  return ledger;
}

function safeErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : "unknown replication error";
  return (message || "unknown replication error").slice(0, 4_096);
}

export class ReplicatingContentStore implements ContentStore {
  private readonly local: LocalContentAddressedStore;
  private readonly rootDirectory: string;
  private readonly ledgerPath: string;

  constructor(
    rootDirectory: string,
    private readonly target: ReplicationTarget,
    private readonly now: () => Date = () => new Date(),
  ) {
    this.rootDirectory = path.normalize(path.resolve(rootDirectory));
    this.local = new LocalContentAddressedStore(this.rootDirectory);
    this.ledgerPath = path.join(this.rootDirectory, "replication.json");
  }

  putEncryptedEnvelope(envelope: CiphertextEnvelope): Promise<{ cid: string }> {
    return this.local.putEncryptedEnvelope(envelope);
  }

  async putPublicArtifact(
    artifact: PublicArtifact,
  ): Promise<{ cid: string; replication: "replicated" | "failed" }> {
    assertPublicArtifact(artifact);
    const expectedBytes = canonicalBytes(artifact);
    const digest = sha256HexBytes(expectedBytes);
    const cid = cidV1FromSha256Hex(digest);

    const localResult = await this.local.putPublicArtifact(artifact);
    if (localResult.cid !== cid) {
      throw new Error(`Local artifact CID mismatch for ${digest}`);
    }
    const storedBytes = await this.readLocalArtifact(digest, cid);
    if (!exactBytes(storedBytes, expectedBytes)) {
      throw new Error(`Local artifact canonical bytes mismatch for ${digest}`);
    }

    const replication = await this.serialized(async () => {
      const ledger = await this.readLedger();
      if (ledger[digest]?.state === "replicated") return "replicated" as const;
      return this.attemptReplication(ledger, digest, cid, storedBytes);
    });
    return { cid, replication };
  }

  async retryPending(): Promise<void> {
    await this.serialized(async () => {
      const ledger = await this.readLedger();
      const retryable = Object.entries(ledger).filter(
        ([, entry]) => entry.state === "pending" || entry.state === "failed",
      );

      const jobs = await Promise.all(
        retryable.map(async ([digest, entry]) => ({
          digest,
          cid: entry.cid,
          bytes: await this.readLocalArtifact(digest, entry.cid),
        })),
      );

      for (const job of jobs) {
        await this.attemptReplication(ledger, job.digest, job.cid, job.bytes);
      }
    });
  }

  private serialized<T>(operation: () => Promise<T>): Promise<T> {
    return serializedLedgerOperation(this.ledgerPath, operation);
  }

  private async attemptReplication(
    ledger: ReplicationLedger,
    digest: string,
    cid: string,
    bytes: Uint8Array,
  ): Promise<"replicated" | "failed"> {
    const attempts = (ledger[digest]?.attempts ?? 0) + 1;
    ledger[digest] = {
      state: "pending",
      attempts,
      updatedAt: this.timestamp(),
      cid,
    };
    await this.writeLedger(ledger);

    try {
      const result = await this.target.putBytes(Uint8Array.from(bytes));
      if (result.cid !== cid) {
        throw new Error(`Replication CID mismatch: expected ${cid}, received ${result.cid}`);
      }
      ledger[digest] = {
        state: "replicated",
        attempts,
        updatedAt: this.timestamp(),
        cid,
      };
    } catch (error) {
      ledger[digest] = {
        state: "failed",
        attempts,
        lastError: safeErrorMessage(error),
        updatedAt: this.timestamp(),
        cid,
      };
    }
    await this.writeLedger(ledger);
    return ledger[digest].state === "replicated" ? "replicated" : "failed";
  }

  private async readLocalArtifact(digest: string, cid: string): Promise<Uint8Array> {
    if (!SHA256_DIGEST.test(digest) || cid !== cidV1FromSha256Hex(digest)) {
      throw new Error(`Local artifact integrity mismatch for ${digest}`);
    }
    const localCid = `sha256-${digest.slice(2)}`;
    let bytes: Uint8Array;
    try {
      bytes = new Uint8Array(
        await readFile(path.join(this.rootDirectory, "public", `${localCid}.json`)),
      );
    } catch (error) {
      throw new Error(`Local artifact integrity mismatch for ${digest}`, { cause: error });
    }
    if (sha256HexBytes(bytes) !== digest) {
      throw new Error(`Local artifact integrity mismatch for ${digest}`);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    } catch (error) {
      throw new Error(`Local artifact integrity mismatch for ${digest}`, { cause: error });
    }
    if (!isPublicArtifact(parsed) || !exactBytes(canonicalBytes(parsed), bytes)) {
      throw new Error(`Local artifact integrity mismatch for ${digest}`);
    }
    return bytes;
  }

  private async readLedger(): Promise<ReplicationLedger> {
    let raw: string;
    try {
      raw = await readFile(this.ledgerPath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return {};
      throw error;
    }
    return parseLedger(raw);
  }

  private async writeLedger(ledger: ReplicationLedger): Promise<void> {
    const temporaryPath = `${this.ledgerPath}.${process.pid}.${randomUUID()}.tmp`;
    await mkdir(path.dirname(this.ledgerPath), { recursive: true });
    try {
      await writeFile(temporaryPath, `${JSON.stringify(ledger, null, 2)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
      await rename(temporaryPath, this.ledgerPath);
    } catch (error) {
      await rm(temporaryPath, { force: true }).catch(() => undefined);
      throw error;
    }
  }

  private timestamp(): string {
    return this.now().toISOString();
  }
}
