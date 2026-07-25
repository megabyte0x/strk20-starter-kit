import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import type { DatabaseState, Organization } from "@/domain/types";

function emptyState(organization: Organization): DatabaseState {
  return {
    schemaVersion: 1,
    organizations: [organization],
    reports: [],
    posts: [],
    votes: [],
    tips: [],
    challenges: [],
    payouts: [],
  };
}

export class FileRepository {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly filePath: string,
    private readonly seedOrganization: Organization,
  ) {}

  async initialize(): Promise<void> {
    await mkdir(path.dirname(this.filePath), { recursive: true });
    try {
      await readFile(this.filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      await this.write(emptyState(this.seedOrganization));
    }
  }

  async read(): Promise<DatabaseState> {
    await this.initialize();
    const raw = await readFile(this.filePath, "utf8");
    return JSON.parse(raw) as DatabaseState;
  }

  async transaction<T>(operation: (state: DatabaseState) => T | Promise<T>): Promise<T> {
    const run = this.queue.then(async () => {
      const state = await this.read();
      const result = await operation(state);
      await this.write(state);
      return result;
    });
    this.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private async write(state: DatabaseState): Promise<void> {
    const temporaryPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    await mkdir(path.dirname(this.filePath), { recursive: true });
    await writeFile(temporaryPath, `${JSON.stringify(state, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    await rename(temporaryPath, this.filePath);
  }
}
