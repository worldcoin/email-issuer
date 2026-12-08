import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BN254_FIELD_MODULUS,
  hexField,
  parseFieldElement,
  type BindingChallenge,
} from "../sdk/types";

const MAX_ENCODED_PROOF_LEN = 1_500_000;
const RUNTIME_TIMEOUT_MS = 15_000;
const VERIFY_TIMEOUT_MS = 30_000;
const REGISTRY_TIMEOUT_MS = 15_000;

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

export interface OwnershipSubmission {
  subject: string;
  proof: string;
}

export function decodePublicInputs(
  proof: unknown,
  missingMessage = "The proof has no public inputs.",
): bigint[] {
  if (
    !proof ||
    typeof proof !== "object" ||
    !("public_inputs" in proof) ||
    !Array.isArray(proof.public_inputs)
  ) {
    throw new HttpError(400, missingMessage);
  }

  return proof.public_inputs.map((entry: unknown) => {
    if (typeof entry !== "string" || !/^[0-9a-f]{64}$/.test(entry)) {
      throw new HttpError(400, "Invalid public input encoding.");
    }
    const bigEndianHex = entry.match(/../g)!.reverse().join("");
    const value = BigInt(`0x${bigEndianHex}`);
    if (value >= BN254_FIELD_MODULUS) {
      throw new HttpError(400, "Public input is outside the field.");
    }
    return value;
  });
}

async function runProcess(
  command: string[],
  timeoutMs: number,
  errorMessage: string,
  stdin?: Blob,
): Promise<string> {
  const child = Bun.spawn(command, {
    stdin,
    stdout: stdin ? "pipe" : "ignore",
    stderr: "ignore",
  });
  const timer = setTimeout(() => child.kill(), timeoutMs);
  try {
    const output = stdin ? await new Response(child.stdout).text() : "";
    if ((await child.exited) !== 0) {
      throw new HttpError(400, errorMessage);
    }
    return output;
  } finally {
    clearTimeout(timer);
  }
}

export async function runRuntime<T>(
  runtime: string,
  command: string,
  input: unknown,
): Promise<T> {
  const output = await runProcess(
    [runtime, command],
    RUNTIME_TIMEOUT_MS,
    "The credential operation failed.",
    new Blob([JSON.stringify(input)]),
  );
  return JSON.parse(output) as T;
}

export async function verifyProof(cli: string, verifier: string, proof: unknown) {
  const directory = await mkdtemp(join(tmpdir(), "email-proof-"));
  try {
    const file = join(directory, "proof.json");
    await Bun.write(file, JSON.stringify(proof));
    await runProcess(
      [cli, "verify", "--verifier", verifier, "--proof", file],
      VERIFY_TIMEOUT_MS,
      "The cryptographic proof is invalid.",
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

export function checkCommitment(value: unknown): string {
  if (typeof value !== "string" || !/^0x[0-9a-f]{64}$/.test(value)) {
    throw new HttpError(400, "Invalid account commitment.");
  }
  const parsed = BigInt(value);
  if (parsed === 0n || parsed >= BN254_FIELD_MODULUS) {
    throw new HttpError(400, "Invalid account commitment.");
  }
  return value;
}

export async function verifyOwnership(
  submission: OwnershipSubmission,
  challenge: BindingChallenge,
  runtime: string,
  cli: string,
  verifier: string,
  validRoot: (root: string) => Promise<boolean>,
) {
  const subject = checkCommitment(submission.subject);
  if (
    parseFieldElement(challenge.nonce, "nonce") === 0n ||
    parseFieldElement(challenge.context, "context") === 0n
  ) {
    throw new HttpError(400, "Invalid ownership challenge.");
  }
  if (
    typeof submission.proof !== "string" ||
    submission.proof.length === 0 ||
    submission.proof.length > MAX_ENCODED_PROOF_LEN ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(submission.proof)
  ) {
    throw new HttpError(400, "Invalid account proof.");
  }

  const converted = await runRuntime<{ root: string; proof: unknown }>(runtime, "ownership", {
    proof: submission.proof,
    subject,
    nonce: hexField(challenge.nonce),
    context: hexField(challenge.context),
  });
  await verifyProof(cli, verifier, converted.proof);

  if (!(await validRoot(hexField(converted.root)))) {
    throw new HttpError(
      400,
      "The account root is not valid on World ID staging. Open your wallet and try again.",
    );
  }
}

export async function isStagingRootValid(root: string): Promise<boolean> {
  const url = new URL("https://gateway.id-infra.worldcoin.dev/is-valid-root");
  url.searchParams.set("root", root);
  const response = await fetch(url, {
    signal: AbortSignal.timeout(REGISTRY_TIMEOUT_MS),
    redirect: "error",
  });
  if (!response.ok) {
    throw new HttpError(503, "The World ID registry is not available. Try again later.");
  }
  const result = (await response.json()) as { valid?: unknown };
  return result.valid === true;
}
