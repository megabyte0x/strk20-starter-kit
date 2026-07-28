import { DomainError } from "@/domain/errors";
import type { ChainCommitmentVerifier, Strk20Reconciler, WalletVoteVerifier } from "./ports";

async function postJson(
  url: string,
  body: unknown,
  failure: {
    code: "UNCONFIRMED_TRANSACTION" | "RECONCILIATION_FAILURE" | "SIGNATURE_FAILURE";
    message: string;
  },
): Promise<Record<string, unknown>> {
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
    });
    if (!response.ok) throw new Error(`verifier responded ${response.status}`);
    return (await response.json()) as Record<string, unknown>;
  } catch {
    throw new DomainError(failure.code, failure.message, 422);
  }
}

export class DemoCommitmentVerifier implements ChainCommitmentVerifier {
  async verify(_input: Parameters<ChainCommitmentVerifier["verify"]>[0]) {
    return { kind: "demo", status: "demo_confirmed" } as const;
  }
}

export class HttpCommitmentVerifier implements ChainCommitmentVerifier {
  constructor(private readonly endpoint?: string) {}

  async verify(input: Parameters<ChainCommitmentVerifier["verify"]>[0]) {
    if (!this.endpoint) {
      throw new DomainError(
        "UNCONFIRMED_TRANSACTION",
        "Real commitment verification is not configured",
        422,
      );
    }
    const result = await postJson(this.endpoint, input, {
      code: "UNCONFIRMED_TRANSACTION",
      message: "Trusted commitment verifier rejected or could not verify the transaction",
    });
    const expected = [
      "transactionHash",
      "chainId",
      "helperAddress",
      "tokenAddress",
      "amount",
      "organizationId",
      "reportId",
      "reportHash",
      "encryptedDigest",
      "authorPublicKey",
    ] as const;
    const matches = expected.every((field) => {
      const received = result[field];
      const supplied = input[field];
      return typeof received === "string" && received.toLowerCase() === supplied.toLowerCase();
    });
    if (result.confirmed !== true || !matches) {
      return { kind: "chain", status: "failed", reason: "commitment_mismatch" } as const;
    }
    return { kind: "chain", status: "confirmed" } as const;
  }
}

export class DemoStrk20Reconciler implements Strk20Reconciler {
  async reconcile(_input: Parameters<Strk20Reconciler["reconcile"]>[0]) {
    return {
      kind: "demo",
      transactionStatus: "demo_confirmed",
      reconciled: true,
    } as const;
  }
}

export class HttpStrk20Reconciler implements Strk20Reconciler {
  constructor(private readonly endpoint?: string) {}

  async reconcile(input: Parameters<Strk20Reconciler["reconcile"]>[0]) {
    if (!this.endpoint) {
      throw new DomainError(
        "RECONCILIATION_FAILURE",
        "Real STRK20 reconciliation is not configured",
        422,
      );
    }
    const result = await postJson(this.endpoint, input, {
      code: "RECONCILIATION_FAILURE",
      message: "The organization could not reconcile the private transfer",
    });
    const transactionStatus = typeof result.transactionStatus === "string"
      ? result.transactionStatus
      : "failed";
    const allowed = new Set([
      "confirmed",
      "failed",
      "rejected",
      "timed_out",
      "reverted",
    ]);
    if (!allowed.has(transactionStatus)) {
      throw new DomainError("RECONCILIATION_FAILURE", "Verifier returned an invalid status", 422);
    }
    return {
      kind: "chain",
      transactionStatus: transactionStatus as "confirmed" | "failed" | "rejected" | "timed_out" | "reverted",
      reconciled: transactionStatus === "confirmed" && result.reconciled === true,
      reason: typeof result.reason === "string" ? result.reason : undefined,
    } as const;
  }
}

export class DemoWalletVoteVerifier implements WalletVoteVerifier {
  async verify(_input: Parameters<WalletVoteVerifier["verify"]>[0]) {
    return { kind: "demo", valid: true } as const;
  }
}

export class HttpWalletVoteVerifier implements WalletVoteVerifier {
  constructor(private readonly endpoint?: string) {}

  async verify(input: Parameters<WalletVoteVerifier["verify"]>[0]) {
    if (!this.endpoint) {
      throw new DomainError(
        "SIGNATURE_FAILURE",
        "Starknet account-signature verification is not configured",
        401,
      );
    }
    const result = await postJson(this.endpoint, input, {
      code: "SIGNATURE_FAILURE",
      message: "The Starknet account signature could not be verified",
    });
    return { kind: "chain", valid: result.valid === true } as const;
  }
}
