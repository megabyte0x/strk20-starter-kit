import { apiResponse, readJson } from "@/server/http";
import { getCanaryService } from "@/server/container";
import { ciphertextEnvelope, hex, object, signature, string } from "@/server/validation";

export const runtime = "nodejs";

export async function GET(request: Request) {
  return apiResponse(async () => {
    const organizationId = new URL(request.url).searchParams.get("organizationId") ?? undefined;
    return { reports: await getCanaryService().listReports(organizationId) };
  });
}

export async function POST(request: Request) {
  return apiResponse(async () => {
    const body = object(await readJson(request));
    const input = {
      organizationId: string(body, "organizationId", { max: 120 }),
      reportHash: hex(body, "reportHash"),
      encryptedDigest: hex(body, "encryptedDigest"),
      reportId: string(body, "reportId", { max: 160 }),
      authorPublicKey: hex(body, "authorPublicKey"),
      authorSignature: signature(body.authorSignature),
      commitmentTransactionHash: hex(body, "commitmentTransactionHash"),
      envelope: ciphertextEnvelope(body.envelope),
    };
    return getCanaryService().submitReport(input);
  }, 201);
}
