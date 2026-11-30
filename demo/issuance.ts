import { createHash } from "node:crypto";
import { parseFieldElement, type IssuanceRecord, type PublicKeyCoords } from "../sdk/types";
import { decodePublicInputs, HttpError, verifyProof } from "./verification";

const GOOGLE_CERTS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_KEY_CACHE_TTL_MS = 60 * 60 * 1000;
const GOOGLE_KEY_MIN_REFRESH_MS = 60 * 1000;

export interface GoogleKey {
  n?: string;
  e?: string;
  kty?: string;
  alg?: string;
}

export type GoogleKeyFetcher = (forceRefresh?: boolean) => Promise<GoogleKey[]>;

export interface TrustedIssuanceVerifier {
  clientId: string;
  issuer: PublicKeyCoords;
  cli: string;
  verifier: string;
  keys: GoogleKeyFetcher;
}

function matchesTrustedGoogleKey(keys: GoogleKey[], modulus: string): boolean {
  return keys.some(
    (key) =>
      key.kty === "RSA" &&
      key.e === "AQAB" &&
      key.n === modulus &&
      (!key.alg || key.alg === "RS256"),
  );
}

export async function verifyIssuance(record: IssuanceRecord, trusted: TrustedIssuanceVerifier) {
  if (!record || typeof record !== "object") {
    throw new HttpError(400, "Invalid issuance statement.");
  }
  const nowSecs = Math.floor(Date.now() / 1000);
  if (
    record.version !== 1 ||
    !trusted.clientId ||
    record.client_id !== trusted.clientId ||
    !Number.isSafeInteger(record.verified_at) ||
    record.verified_at <= 0 ||
    record.verified_at > nowSecs ||
    typeof record.modulus !== "string" ||
    !/^[A-Za-z0-9_-]{342}$/.test(record.modulus)
  ) {
    throw new HttpError(400, "Invalid issuance statement.");
  }

  const modulus = Buffer.from(record.modulus, "base64url");
  if (
    modulus.length !== 256 ||
    modulus[0]! < 0x80 ||
    modulus.toString("base64url") !== record.modulus
  ) {
    throw new HttpError(400, "Invalid Google key encoding.");
  }

  const commitment = parseFieldElement(record.commitment, "issuance statement");
  const expectedIssuerX = parseFieldElement(trusted.issuer.x, "trusted issuer");
  const expectedIssuerY = parseFieldElement(trusted.issuer.y, "trusted issuer");
  const recordIssuerX = parseFieldElement(record.issuer?.x, "credential issuer");
  const recordIssuerY = parseFieldElement(record.issuer?.y, "credential issuer");

  let values: bigint[];
  try {
    values = decodePublicInputs(record.proof, "Missing issuance proof inputs.");
  } catch (error) {
    if (error instanceof Error && error.message === "Missing issuance proof inputs.") {
      throw new HttpError(400, error.message);
    }
    throw new HttpError(400, "The issuance proof does not match its public statement.");
  }

  const clientIdHash = createHash("sha256").update(trusted.clientId).digest();
  const expected = [
    ...Array.from(modulus, BigInt),
    ...Array.from(clientIdHash, BigInt),
    BigInt(record.verified_at),
    commitment,
    expectedIssuerX,
    expectedIssuerY,
  ];
  if (
    values.length !== expected.length ||
    values.some((value, index) => value !== expected[index])
  ) {
    throw new HttpError(400, "The issuance proof does not match its public statement.");
  }

  if (recordIssuerX !== expectedIssuerX || recordIssuerY !== expectedIssuerY) {
    throw new HttpError(400, "Wrong credential issuer.");
  }

  let keys = await trusted.keys(false);
  if (!matchesTrustedGoogleKey(keys, record.modulus)) {
    keys = await trusted.keys(true);
  }
  if (!matchesTrustedGoogleKey(keys, record.modulus)) {
    throw new HttpError(400, "The issuance proof uses an untrusted Google key.");
  }

  await verifyProof(trusted.cli, trusted.verifier, record.proof);
  return { valid: true, commitment: record.commitment };
}

export function createGoogleKeyFetcher(
  certsUrl = GOOGLE_CERTS_URL,
  options: {
    ttlMs?: number;
    minRefreshMs?: number;
    now?: () => number;
    fetchKeys?: () => Promise<GoogleKey[]>;
  } = {},
): GoogleKeyFetcher {
  const ttlMs = options.ttlMs ?? GOOGLE_KEY_CACHE_TTL_MS;
  const minRefreshMs = options.minRefreshMs ?? GOOGLE_KEY_MIN_REFRESH_MS;
  const now = options.now ?? Date.now;
  const fetchKeys =
    options.fetchKeys ??
    (async () => {
      const response = await fetch(certsUrl, {
        signal: AbortSignal.timeout(15_000),
        redirect: "error",
      });
      if (!response.ok) {
        throw new HttpError(503, "Google signing keys are unavailable.");
      }
      const payload = (await response.json()) as { keys?: GoogleKey[] };
      if (!Array.isArray(payload.keys)) {
        throw new HttpError(503, "Google signing keys response is invalid.");
      }
      return payload.keys;
    });

  let cached: { fetchedAt: number; keys: GoogleKey[] } | undefined;

  return async (forceRefresh = false): Promise<GoogleKey[]> => {
    const current = now();
    if (cached) {
      const age = current - cached.fetchedAt;
      if (!forceRefresh && age < ttlMs) {
        return cached.keys;
      }
      if (forceRefresh && age < minRefreshMs) {
        return cached.keys;
      }
    }
    const keys = await fetchKeys();
    cached = { fetchedAt: now(), keys };
    return keys;
  };
}

export const googleKeys: GoogleKeyFetcher = createGoogleKeyFetcher();
