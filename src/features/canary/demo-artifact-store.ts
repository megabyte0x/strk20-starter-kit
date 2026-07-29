import { cidV1FromSha256Hex } from "@/domain/cid";
import type { ReleasedReportArtifact } from "@/domain/types";
import { canonicalJson, sha256CanonicalJson } from "./crypto";

interface DemoArtifactStorage {
  setItem(key: string, value: string): void;
  getItem(key: string): string | null;
}

const DEMO_ARTIFACT_STORAGE_PREFIX = "canary:released-artifact:";

export function demoArtifactStorageKey(cid: string) {
  return `${DEMO_ARTIFACT_STORAGE_PREFIX}${cid}`;
}

export async function storeDemoReleasedArtifact(
  input: {
    artifact: ReleasedReportArtifact;
    artifactSha256: string;
  },
  storage: DemoArtifactStorage,
): Promise<{ cid: string; replication: "local" }> {
  const canonicalArtifact = canonicalJson(input.artifact);
  const actualSha256 = await sha256CanonicalJson(input.artifact);
  if (actualSha256 !== input.artifactSha256) {
    throw new Error("Cannot persist a released artifact whose digest does not match its canonical bytes.");
  }

  const cid = cidV1FromSha256Hex(actualSha256);
  const key = demoArtifactStorageKey(cid);
  storage.setItem(key, canonicalArtifact);
  if (storage.getItem(key) !== canonicalArtifact) {
    throw new Error("Browser storage could not persist the released artifact exactly.");
  }

  return { cid, replication: "local" };
}
