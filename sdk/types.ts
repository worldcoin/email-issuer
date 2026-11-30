export const EMAIL_MAX = 96;
export const DOMAIN_MAX = 63;
export const TEST_SCHEMA = 65001n;
export const BN254_FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export type Environment = "staging" | "production";

export interface PublicKeyCoords {
  x: string;
  y: string;
}

export interface ProofRequest {
  nonce: string;
  audience: string;
  now: string;
  domain: string;
  discloseEmail: boolean;
  ownershipContext?: string;
}

export interface BindingChallenge {
  nonce: string;
  context: string;
}

export interface IssuanceRecord {
  version: 1;
  proof: unknown;
  client_id: string;
  modulus: string;
  verified_at: number;
  commitment: string;
  issuer: PublicKeyCoords;
}

export interface IssuanceBundle {
  id: string;
  record: IssuanceRecord;
  opening: string;
}

export type LiveCredential = Omit<
  Fixture,
  "holder_seed" | "account" | "account_root" | "credential"
> & {
  credential: string;
  binding: "world-id";
  environment: Environment;
  issuance?: IssuanceBundle;
};

export type LiveProofInputs = LiveCredential & {
  holder_commitment: string;
  holder_blinder: string;
  leaf_index: string;
};

export interface Fixture {
  email: string;
  domain: string;
  schema: number;
  factor: string;
  credential: Record<string, unknown>;
  issuer: PublicKeyCoords;
  account_root: string;
  account: Record<string, unknown>;
  email_salt: number[];
  domain_salt: number[];
  holder_seed: number[];
  source?: "google";
}

export interface ProofResult {
  proof: string;
  durationMs: number;
  bytes: number;
}

export interface VerifiedResult {
  valid: true;
  domain: string;
  email?: string;
}

export type ProverWorkerMessage =
  | { status: string }
  | { result: ProofResult }
  | { error: string };

const utf8Encoder = new TextEncoder();

export function isLiveCredential(value: Fixture | LiveCredential): value is LiveCredential {
  return "binding" in value && value.binding === "world-id";
}

/** Generates a random non-zero BN254 field element as `0x` + 64 lowercase hex digits. */
export function randomField(): string {
  const bytes = new Uint8Array(31);
  do {
    crypto.getRandomValues(bytes);
  } while (bytes.every((byte) => byte === 0));
  const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
  return `0x00${hex}`;
}

export function hexField(value: string): string {
  const parsed = parseFieldElement(value, "field element");
  return "0x" + parsed.toString(16).padStart(64, "0");
}

export function parseFieldElement(value: unknown, label = "field element"): bigint {
  if (typeof value !== "string" && typeof value !== "number" && typeof value !== "bigint") {
    throw new Error(`Invalid ${label}.`);
  }
  if (typeof value === "string" && value.trim() === "") {
    throw new Error(`Invalid ${label}.`);
  }
  let parsed: bigint;
  try {
    parsed = BigInt(value);
  } catch {
    throw new Error(`Invalid ${label}.`);
  }
  if (parsed < 0n || parsed >= BN254_FIELD_MODULUS) {
    throw new Error(`Invalid ${label}.`);
  }
  return parsed;
}

export function isValidDomain(domain: string): boolean {
  if (domain.length === 0 || domain.length > DOMAIN_MAX) {
    return false;
  }
  return domain.split(".").every(
    (label) =>
      label.length > 0 &&
      /^[a-z0-9-]+$/.test(label) &&
      !label.startsWith("-") &&
      !label.endsWith("-"),
  );
}

export function padded(text: string, maxLength: number): number[] {
  const bytes = utf8Encoder.encode(text);
  if (bytes.length > maxLength) {
    throw new Error("The value is too long for this test circuit.");
  }
  const output = new Array<number>(maxLength).fill(0);
  for (let i = 0; i < bytes.length; i++) {
    output[i] = bytes[i]!;
  }
  return output;
}

export function circuitRequest(request: ProofRequest, email: string) {
  const domainBytes = utf8Encoder.encode(request.domain);
  const disclosedText = request.discloseEmail ? email : "";
  const disclosedBytes = utf8Encoder.encode(disclosedText);

  return {
    nonce: request.nonce,
    audience: request.audience,
    now: request.now,
    domain_len: domainBytes.length,
    domain: padded(request.domain, DOMAIN_MAX),
    disclose_email: request.discloseEmail,
    disclosed_email_len: disclosedBytes.length,
    disclosed_email: padded(disclosedText, EMAIL_MAX),
  };
}
