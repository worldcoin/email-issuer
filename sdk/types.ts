export const EMAIL_MAX = 96;
export const DOMAIN_MAX = 63;
export const DEFAULT_WORK_SCHEMA = 65001n;
export const DEFAULT_SCHOOL_SCHEMA = 65002n;
export const CREDENTIAL_TTL_SECONDS = 31_536_000;
export const BN254_FIELD_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export type Environment = "staging" | "production";
export type Category = "work" | "school";
export type Operation = "enroll" | "renew" | "reissue";
export type Provider = "google";

export interface PublicKeyCoords {
  x: string;
  y: string;
}

export interface SubjectsInput {
  work?: string;
  school?: string;
}

export interface ApiErrorBody {
  error: string;
  message: string;
  retryable: boolean;
}

export interface ProofRequest {
  nonce: string;
  audience: string;
  now: string;
  /** Required lower bound on the credential's `genesis_issued_at` (Unix seconds). Defaults to `"0"`. */
  genesisIssuedAtMin?: string;
  domain: string;
  discloseEmail: boolean;
  issuerSchemaId?: number;
  ownershipContext?: string;
}

export interface BindingChallenge {
  nonce: string;
  context: string;
}

export interface EnrollmentChallenge extends BindingChallenge {
  challengeId: string;
  operation: Operation;
  category: Category;
  categoryMask: number;
  organization?: string;
  issuerSchemaId: number;
  expiresAt: string;
}

export interface IssuanceRecord {
  version: 2;
  proof: unknown;
  clientId: string;
  modulus: string;
  verifiedAt: number;
  issuerSchemaId: number;
  commitment: string;
  issuer: PublicKeyCoords;
}

export interface IssuanceSummary {
  id: string;
  commitment: string;
  opening: string;
  url: string;
}

export interface IssuedCredentialResult {
  category: Category;
  categoryMask: number;
  issuerSchemaId: number;
  environment: Environment;
  provider: Provider;
  operation: Operation;
  binding: "world-id";
  email: string;
  domain: string;
  organization?: string;
  /** Standard Base64-encoded UTF-8 JSON bytes of `world_id_primitives::Credential`. */
  credential: string;
  issuer: PublicKeyCoords;
  issuance?: IssuanceSummary;
}

export interface LiveCredential extends IssuedCredentialResult {
  factor: string;
}

export type LiveProofInputs = LiveCredential & {
  holder_commitment: string;
  holder_blinder: string;
  leaf_index: string;
};

export interface Fixture {
  email: string;
  domain: string;
  issuerSchemaId: number;
  categoryMask: number;
  factor: string;
  credential: Record<string, unknown>;
  issuer: PublicKeyCoords;
  account_root: string;
  account: Record<string, unknown>;
  holder_seed: number[];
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
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });
const BYTES_PER_CHUNK = 31;

export function isLiveCredential(value: Fixture | LiveCredential): value is LiveCredential {
  return "binding" in value && value.binding === "world-id";
}

/** Decodes standard Base64 UTF-8 JSON credential bytes returned by World ID 4.0 issuers. */
export function decodeCredentialBase64(encoded: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    throw new Error("Invalid base64 credential.");
  }
  const binary = atob(encoded);
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

/** Encodes raw UTF-8 JSON credential bytes as standard Base64. */
export function encodeCredentialBase64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 0x8000)));
  }
  return btoa(chunks.join(""));
}

/** Unpacks Policy v1 canonical email bytes from `claims[0..=3]` (31-byte little-endian chunks). */
export function unpackEmailClaims(claims: readonly unknown[]): string {
  if (claims.length < 4) {
    throw new Error("Expected at least 4 email claim elements.");
  }
  const bytes = new Uint8Array(EMAIL_MAX);
  for (let chunkIndex = 0; chunkIndex < 4; chunkIndex++) {
    let value = parseFieldElement(claims[chunkIndex], `claims[${chunkIndex}]`);
    const start = chunkIndex * BYTES_PER_CHUNK;
    const width = Math.min(BYTES_PER_CHUNK, EMAIL_MAX - start);
    for (let j = 0; j < width; j++) {
      bytes[start + j] = Number(value & 0xffn);
      value >>= 8n;
    }
    if (value !== 0n) {
      throw new Error("Email claim chunk has non-zero high padding bytes.");
    }
  }
  const nullIndex = bytes.indexOf(0);
  const len = nullIndex === -1 ? EMAIL_MAX : nullIndex;
  for (let i = len; i < EMAIL_MAX; i++) {
    if (bytes[i] !== 0) {
      throw new Error("Email claim contains non-zero byte after null terminator.");
    }
  }
  const emailBytes = bytes.subarray(0, len);
  const email = utf8Decoder.decode(emailBytes);
  const atIndex = email.indexOf("@");
  if (
    emailBytes.length === 0 ||
    atIndex <= 0 ||
    atIndex !== email.lastIndexOf("@") ||
    !emailBytes.every((b) => b >= 33 && b <= 126 && b !== 43 && b !== 92 && (b < 65 || b > 90)) ||
    !isValidDomain(email.slice(atIndex + 1))
  ) {
    throw new Error("Unpacked email claim is not in Policy v1 canonical form.");
  }
  return email;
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
    genesis_issued_at_min: request.genesisIssuedAtMin ?? "0",
    domain_len: domainBytes.length,
    domain: padded(request.domain, DOMAIN_MAX),
    disclose_email: request.discloseEmail,
    disclosed_email_len: disclosedBytes.length,
    disclosed_email: padded(disclosedText, EMAIL_MAX),
  };
}
