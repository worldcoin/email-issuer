import { EmailIssuer } from "./client";
import init, { issuanceCommitment } from "./runtime/email_poc_runtime";
import { parseFieldElement, type IssuanceRecord, type LiveCredential } from "./types";

let runtimeInit: Promise<unknown> | undefined;

function ensureRuntime(): Promise<unknown> {
  runtimeInit ??= init().catch((error) => {
    runtimeInit = undefined;
    throw error;
  });
  return runtimeInit;
}

/**
 * Fetches the public issuance proof record from the trusted issuer origin, checks that it commits
 * to `value.credential` via `value.issuance.opening`, and verifies the proof via `verifierUrl`.
 */
export async function verifyIssuedCredential(
  value: LiveCredential,
  verifierUrl: string,
  issuerUrl: string,
  signal: AbortSignal,
) {
  if (!value.issuance) {
    throw new Error("The issuer did not return an issuance proof.");
  }
  signal.throwIfAborted();

  await ensureRuntime();
  signal.throwIfAborted();

  const expected = parseFieldElement(
    issuanceCommitment(value.credential, value.issuance.opening),
    "credential commitment",
  );
  const summaryCommitment = parseFieldElement(value.issuance.commitment, "issuance commitment");
  if (expected !== summaryCommitment) {
    throw new Error("The issuance proof belongs to a different credential.");
  }

  const record: IssuanceRecord = await new EmailIssuer(issuerUrl).issuanceRecord(
    value.issuance.id,
    signal,
  );
  signal.throwIfAborted();

  if (
    record.issuerSchemaId !== value.issuerSchemaId ||
    parseFieldElement(record.issuer?.x, "record issuer x") !==
      parseFieldElement(value.issuer.x, "credential issuer x") ||
    parseFieldElement(record.issuer?.y, "record issuer y") !==
      parseFieldElement(value.issuer.y, "credential issuer y")
  ) {
    throw new Error("The issuance proof uses a different issuer key or schema.");
  }

  const recorded = parseFieldElement(record.commitment, "issuance record commitment");
  if (expected !== recorded) {
    throw new Error("The issuance proof belongs to a different credential.");
  }

  const response = await fetch(new URL("/api/email-poc/issuance/verify", verifierUrl), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(record),
    signal,
  });

  const result = (await response.json().catch(() => null)) as {
    valid?: boolean;
    commitment?: string;
    error?: string;
  } | null;

  if (
    !response.ok ||
    result?.valid !== true ||
    !result.commitment ||
    parseFieldElement(result.commitment, "verified commitment") !== expected
  ) {
    throw new Error(result?.error ?? "The public issuance proof did not verify.");
  }
}
