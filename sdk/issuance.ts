import init, { issuanceCommitment } from "./runtime/email_poc_runtime";
import { parseFieldElement, type LiveCredential } from "./types";

let runtimeInit: Promise<unknown> | undefined;

function ensureRuntime(): Promise<unknown> {
  runtimeInit ??= init().catch((error) => {
    runtimeInit = undefined;
    throw error;
  });
  return runtimeInit;
}

export async function verifyIssuedCredential(
  value: LiveCredential,
  verifierUrl: string,
  signal: AbortSignal,
) {
  if (!value.issuance) {
    throw new Error("The issuer did not return an issuance proof.");
  }
  signal.throwIfAborted();

  if (
    parseFieldElement(value.issuance.record.issuer?.x, "record issuer x") !==
      parseFieldElement(value.issuer.x, "credential issuer x") ||
    parseFieldElement(value.issuance.record.issuer?.y, "record issuer y") !==
      parseFieldElement(value.issuer.y, "credential issuer y")
  ) {
    throw new Error("The issuance proof uses a different issuer key.");
  }

  await ensureRuntime();
  signal.throwIfAborted();

  const expected = parseFieldElement(
    issuanceCommitment(value.credential, value.issuance.opening),
    "credential commitment",
  );
  const recorded = parseFieldElement(value.issuance.record.commitment, "issuance commitment");
  if (expected !== recorded) {
    throw new Error("The issuance proof belongs to a different credential.");
  }

  const response = await fetch(new URL("/api/email-poc/issuance/verify", verifierUrl), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(value.issuance.record),
    signal,
  });

  let result: { valid?: boolean; commitment?: string; error?: string } | null = null;
  try {
    result = (await response.json()) as { valid?: boolean; commitment?: string; error?: string };
  } catch {
    result = null;
  }

  if (
    !response.ok ||
    result?.valid !== true ||
    !result.commitment ||
    parseFieldElement(result.commitment, "verified commitment") !== expected
  ) {
    throw new Error(result?.error ?? "The public issuance proof did not verify.");
  }
}
