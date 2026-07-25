import assert from "node:assert/strict";
import test from "node:test";
import {
  canonicalizeReport,
  base64ToBytes,
  bytesToBase64,
  createAuthorship,
  createConfidentialReportPackage,
  decryptOrganizationEnvelope,
  encryptForOrganization,
  generateOrganizationEncryptionKeys,
  protectReceipt,
  sha256CanonicalJson,
  unlockReceipt,
  validateConfidentialReportPackage,
  verifyReceiptMatchesReport,
} from "./crypto";
import type { ReceiptPayload } from "./types";

test("report canonicalization normalizes line endings, whitespace, Unicode, and evidence order", () => {
  const first = canonicalizeReport({
    organizationId: "org-1 ",
    body: "  Cafe\u0301  \r\nSecond line\t\r\n",
    evidence: [
      { name: "z.txt", type: "TEXT/PLAIN", size: 2, lastModified: 2, encoding: "base64", contentBase64: "eno=" },
      { name: "a.txt", type: "text/plain", size: 1, lastModified: 1, encoding: "base64", contentBase64: "YQ==" },
    ],
  });
  const second = canonicalizeReport({
    organizationId: "org-1",
    body: "Café\nSecond line",
    evidence: [
      { name: "a.txt", type: "text/plain", size: 1, lastModified: 1, encoding: "base64", contentBase64: "YQ==" },
      { name: "z.txt", type: "text/plain", size: 2, lastModified: 2, encoding: "base64", contentBase64: "eno=" },
    ],
  });
  assert.equal(first, second);
});

test("hybrid report envelope decrypts only with the matching local organization key", async () => {
  const matching = await generateOrganizationEncryptionKeys();
  const different = await generateOrganizationEncryptionKeys();
  const envelope = await encryptForOrganization("confidential report", matching.publicKey);
  assert.equal(await decryptOrganizationEnvelope(envelope, matching.privateKey), "confidential report");
  await assert.rejects(() => decryptOrganizationEnvelope(envelope, different.privateKey));
});

test("encrypted confidential package round-trips evidence bytes and rejects modified bindings", async () => {
  const sample = new Uint8Array([0, 1, 2, 127, 128, 255]);
  const canonical = canonicalizeReport({
    organizationId: "org-1",
    body: "Evidence-bearing disclosure ".repeat(5),
    evidence: [{
      name: "sample.bin",
      type: "application/octet-stream",
      size: sample.length,
      lastModified: 1,
      encoding: "base64",
      contentBase64: bytesToBase64(sample),
    }],
  });
  const authorship = createAuthorship(canonical);
  const reportPackage = createConfidentialReportPackage(canonical, authorship);
  const keys = await generateOrganizationEncryptionKeys();
  const envelope = await encryptForOrganization(JSON.stringify(reportPackage), keys.publicKey);
  const plaintext = await decryptOrganizationEnvelope(envelope, keys.privateKey);
  const validated = validateConfidentialReportPackage(plaintext, {
    reportHash: authorship.canonicalReportHash,
    authorPublicKey: authorship.authorPublicKey,
    authorSignature: authorship.signature,
  });
  const report = JSON.parse(validated.canonicalReport) as { evidence: Array<{ contentBase64: string }> };
  assert.deepEqual(base64ToBytes(report.evidence[0].contentBase64), sample);

  await assert.rejects(
    async () => validateConfidentialReportPackage(JSON.stringify({
      ...reportPackage,
      canonicalReport: `${reportPackage.canonicalReport} `,
    })),
    /hash does not match/,
  );
  assert.throws(
    () => validateConfidentialReportPackage(JSON.stringify({
      ...reportPackage,
      authorSignature: { ...reportPackage.authorSignature, r: "0x1" },
    })),
    /signature is invalid/,
  );
});

test("protected receipt round-trips and rejects wrong password or modified report", async () => {
  const canonical = canonicalizeReport({ organizationId: "org-1", body: "A".repeat(100), evidence: [] });
  const authorship = createAuthorship(canonical);
  const payload: ReceiptPayload = {
    type: "canary-receipt-payload",
    version: 1,
    reportId: "report-1",
    organizationId: "org-1",
    coordinates: "cid-1",
    reportHash: authorship.canonicalReportHash,
    encryptedDigest: await sha256CanonicalJson({ envelope: "ciphertext" }),
    canonicalReportHash: authorship.canonicalReportHash,
    authorPublicKey: authorship.authorPublicKey,
    signature: authorship.signature,
    authorSecret: authorship.authorSecret,
    createdAt: new Date(0).toISOString(),
  };
  const receipt = await protectReceipt(payload, "correct horse battery staple");
  assert.deepEqual(await unlockReceipt(receipt, "correct horse battery staple"), payload);
  await assert.rejects(() => unlockReceipt(receipt, "wrong password"), /Invalid receipt or password/);
  assert.equal(verifyReceiptMatchesReport(payload, canonical), true);
  assert.equal(
    verifyReceiptMatchesReport(
      payload,
      canonicalizeReport({ organizationId: "org-1", body: "B".repeat(100), evidence: [] }),
    ),
    false,
  );
});
