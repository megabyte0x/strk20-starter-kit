import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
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
const LOCK_VERSION = "canary-replication-ledger-lock-v1" as const;

interface ReplicationLedgerLockOptions {
  timeoutMs: number;
  pollMs: number;
  staleMs: number;
  beforeStaleTakeover?: () => Promise<void>;
  afterLockPublish?: () => Promise<void>;
}

interface ReplicationLedgerLockOwner {
  version: typeof LOCK_VERSION;
  ownerId: string;
  pid: number;
  target: string;
  acquiredAt: string;
}

const DEFAULT_LOCK_OPTIONS: ReplicationLedgerLockOptions = {
  timeoutMs: 10_000,
  pollMs: 25,
  staleMs: 30_000,
};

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

function processIsRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function lockOwner(value: unknown): ReplicationLedgerLockOwner | null {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const candidate = value as Record<string, unknown>;
  const fields = ["version", "ownerId", "pid", "target", "acquiredAt"];
  if (
    Reflect.ownKeys(candidate).length !== fields.length ||
    !fields.every((field) => Object.hasOwn(candidate, field)) ||
    candidate.version !== LOCK_VERSION ||
    typeof candidate.ownerId !== "string" ||
    candidate.ownerId.length === 0 ||
    typeof candidate.pid !== "number" ||
    !Number.isSafeInteger(candidate.pid) ||
    candidate.pid <= 0 ||
    typeof candidate.target !== "string" ||
    typeof candidate.acquiredAt !== "string" ||
    !CANONICAL_TIMESTAMP.test(candidate.acquiredAt) ||
    !Number.isFinite(Date.parse(candidate.acquiredAt))
  ) {
    return null;
  }
  return candidate as unknown as ReplicationLedgerLockOwner;
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

export class ReplicatingContentStore implements ContentStore {
  private readonly local: LocalContentAddressedStore;
  private readonly rootDirectory: string;
  private readonly ledgerPath: string;
  private readonly lockDirectory: string;
  private readonly lockOptions: ReplicationLedgerLockOptions;

  constructor(
    rootDirectory: string,
    private readonly target: ReplicationTarget,
    private readonly now: () => Date = () => new Date(),
    lockOptions: Partial<ReplicationLedgerLockOptions> = {},
  ) {
    this.rootDirectory = path.normalize(path.resolve(rootDirectory));
    this.local = new LocalContentAddressedStore(this.rootDirectory);
    this.ledgerPath = path.join(this.rootDirectory, "replication.json");
    this.lockDirectory = `${this.ledgerPath}.lock`;
    this.lockOptions = { ...DEFAULT_LOCK_OPTIONS, ...lockOptions };
    if (
      !Number.isFinite(this.lockOptions.timeoutMs) ||
      this.lockOptions.timeoutMs < 0 ||
      !Number.isFinite(this.lockOptions.pollMs) ||
      this.lockOptions.pollMs <= 0 ||
      !Number.isFinite(this.lockOptions.staleMs) ||
      this.lockOptions.staleMs < 0
    ) {
      throw new Error("Invalid replication ledger lock options");
    }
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

    const replication = await this.attemptReplication(digest, cid, storedBytes);
    return { cid, replication };
  }

  async retryPending(): Promise<void> {
    const ledger = await this.readLedger();
    const retryable = Object.entries(ledger).filter(
      ([, entry]) => entry.state === "pending" || entry.state === "failed",
    );
    // One unreadable local artifact must not block retries for the others.
    const failures: string[] = [];
    for (const [digest, entry] of retryable) {
      let bytes: Uint8Array;
      try {
        bytes = await this.readLocalArtifact(digest, entry.cid);
      } catch (error) {
        failures.push(`${digest}: ${error instanceof Error ? error.message : String(error)}`);
        continue;
      }
      await this.attemptReplication(digest, entry.cid, bytes);
    }
    if (failures.length > 0) {
      throw new Error(`Unreadable local artifacts during retry: ${failures.join("; ")}`);
    }
  }

  private ledgerMutation<T>(operation: (ledger: ReplicationLedger) => Promise<T>): Promise<T> {
    return serializedLedgerOperation(this.ledgerPath, async () => {
      const release = await this.acquireLedgerLock();
      try {
        return await operation(await this.readLedger());
      } finally {
        await release();
      }
    });
  }

  private async attemptReplication(
    digest: string,
    cid: string,
    bytes: Uint8Array,
  ): Promise<"replicated" | "failed"> {
    const attempts = await this.ledgerMutation(async (ledger) => {
      if (ledger[digest]?.state === "replicated") return null;
      const nextAttempts = (ledger[digest]?.attempts ?? 0) + 1;
      ledger[digest] = {
        state: "pending",
        attempts: nextAttempts,
        updatedAt: this.timestamp(),
        cid,
      };
      await this.writeLedger(ledger);
      return nextAttempts;
    });
    if (attempts === null) return "replicated";

    let outcome: { state: "replicated" } | { state: "failed"; lastError: string };
    try {
      const result = await this.target.putBytes(Uint8Array.from(bytes));
      if (result.cid !== cid) {
        throw new Error(`Replication CID mismatch: expected ${cid}, received ${result.cid}`);
      }
      outcome = { state: "replicated" };
    } catch (error) {
      outcome = { state: "failed", lastError: safeErrorMessage(error) };
    }
    return this.ledgerMutation(async (ledger) => {
      const current = ledger[digest];
      if (!current || current.cid !== cid) {
        throw new Error(`Replication ledger lost the active artifact ${digest}`);
      }
      if (current.state === "replicated") return "replicated" as const;
      const finalAttempts = Math.max(attempts, current.attempts);
      ledger[digest] = outcome.state === "replicated"
        ? {
            state: "replicated",
            attempts: finalAttempts,
            updatedAt: this.timestamp(),
            cid,
          }
        : {
            state: "failed",
            attempts: finalAttempts,
            lastError: outcome.lastError,
            updatedAt: this.timestamp(),
            cid,
          };
      await this.writeLedger(ledger);
      return outcome.state;
    });
  }

  private async acquireLedgerLock(): Promise<() => Promise<void>> {
    const owner: ReplicationLedgerLockOwner = {
      version: LOCK_VERSION,
      ownerId: randomUUID(),
      pid: process.pid,
      target: this.ledgerPath,
      acquiredAt: new Date().toISOString(),
    };
    const deadline = Date.now() + this.lockOptions.timeoutMs;
    for (;;) {
      if (await this.tryPublishLedgerLock(owner)) {
        await this.lockOptions.afterLockPublish?.();
        return this.lockRelease(owner, this.lockDirectory);
      }

      if (await this.reclaimStaleLock()) continue;
      if (Date.now() >= deadline) {
        throw new Error("Replication ledger lock timed out");
      }
      await delay(Math.min(this.lockOptions.pollMs, Math.max(1, deadline - Date.now())));
    }
  }

  private async tryPublishLedgerLock(owner: ReplicationLedgerLockOwner): Promise<boolean> {
    const pendingDirectory = `${this.lockDirectory}.${process.pid}.${randomUUID()}.pending`;
    await mkdir(pendingDirectory);
    try {
      await writeFile(
        path.join(pendingDirectory, "owner.json"),
        JSON.stringify(owner),
        { encoding: "utf8", mode: 0o600, flag: "wx" },
      );
      try {
        await stat(this.lockDirectory);
        return false;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      try {
        await rename(pendingDirectory, this.lockDirectory);
        return true;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "EEXIST" || code === "ENOTEMPTY") return false;
        throw error;
      }
    } finally {
      await rm(pendingDirectory, { recursive: true, force: true }).catch(() => undefined);
    }
  }

  private async reclaimStaleLock(): Promise<boolean> {
    let observedOwner: ReplicationLedgerLockOwner;
    let ageMilliseconds: number;
    let lockModifiedAt: number;
    try {
      lockModifiedAt = (await stat(this.lockDirectory)).mtimeMs;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
      throw error;
    }
    try {
      const raw = await readFile(path.join(this.lockDirectory, "owner.json"), "utf8");
      const parsed = lockOwner(JSON.parse(raw) as unknown);
      if (parsed === null) return false;
      observedOwner = parsed;
      ageMilliseconds = Date.now() - Date.parse(observedOwner.acquiredAt);
      if (!Number.isFinite(ageMilliseconds)) ageMilliseconds = Date.now() - lockModifiedAt;
    } catch {
      return false;
    }
    if (
      ageMilliseconds <= this.lockOptions.staleMs ||
      observedOwner.target !== this.ledgerPath ||
      processIsRunning(observedOwner.pid)
    ) {
      return false;
    }

    await this.lockOptions.beforeStaleTakeover?.();
    const tombstoneRoot = `${this.lockDirectory}.reclaimed`;
    const tombstone = path.join(
      tombstoneRoot,
      createHash("sha256").update(observedOwner.ownerId).digest("hex"),
    );
    await mkdir(tombstoneRoot, { recursive: true });
    try {
      await rename(this.lockDirectory, tombstone);
      return true;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return true;
      if (code === "EEXIST" || code === "ENOTEMPTY") return false;
      throw error;
    }
  }

  private lockRelease(
    owner: ReplicationLedgerLockOwner,
    directory: string,
  ): () => Promise<void> {
    return async () => {
      let current: ReplicationLedgerLockOwner | null = null;
      try {
        current = lockOwner(
          JSON.parse(await readFile(path.join(directory, "owner.json"), "utf8")) as unknown,
        );
      } catch {
        // Ownership validation below fails closed.
      }
      if (
        current?.ownerId !== owner.ownerId ||
        current.target !== this.ledgerPath ||
        current.pid !== process.pid
      ) {
        throw new Error("Replication ledger lock ownership changed before release");
      }
      await rm(directory, { recursive: true });
    };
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
