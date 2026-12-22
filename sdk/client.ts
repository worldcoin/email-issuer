/**
 * Client-side Google email credential flow.
 *
 * The device signs in with Google, verifies the ID token locally, proves the token's email facts
 * with a local ProveKit proof, proves World ID ownership (WIP-103), and receives a signed
 * Credential V1. The issuer routes the proof, then receives only the selected subject and slot
 * opening. The token, email address, email salt and nonce secret stay on the device.
 */
import { decodeProtectedHeader, importJWK, jwtVerify, type JWK, type JWTPayload } from "jose";
import {
  BN254_FIELD_MODULUS,
  type ApiErrorBody,
  type Category,
  type Environment,
  type EvidenceProof,
  type EvidenceStatement,
  type Operation,
  type PublicKeyCoords,
  type StoredEmailCredential,
} from "./types";

/** Prefix of the OIDC nonce preimage. Must equal `proof/evidence` `NONCE_LABEL`. */
export const NONCE_LABEL = "world-id/email-nonce/v1";
export const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"];

export interface IssuerMetadata {
  environment: Environment;
  deployment: string;
  schemas: { work: number; school: number };
  policyVersion: number;
  credentialTtlSeconds: number;
  maxEvidenceAgeSeconds: number;
  challengeTtlSeconds: number;
  providers: "google"[];
  googleClientId: string | null;
  issuer: PublicKeyCoords;
  evidenceCircuit: string;
  uniqueness: string;
}

export interface Challenge {
  challengeId: string;
  nonce: string;
  context: string;
  operation: Operation;
  category: Category;
  organization?: string;
  issuerSchemaId: number;
  expiresAt: string;
}

export interface CredentialResponse {
  credential: string;
  category: Category;
  issuerSchemaId: number;
  operation: Operation;
  organization?: string;
}

export class IssuerApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly retryable: boolean,
  ) {
    super(message);
    this.name = "IssuerApiError";
  }
}

/** Thin HTTP client for the issuer routes. */
export class EmailIssuer {
  constructor(readonly baseUrl: string) {}

  metadata(signal?: AbortSignal) {
    return this.request<IssuerMetadata>("v1/issuer", { method: "GET", signal });
  }

  challenge(
    input: { operation: Operation; preferredCategory?: Category; evidence: EvidenceProof },
    signal?: AbortSignal,
  ) {
    return this.request<Challenge>("v1/challenges", {
      method: "POST",
      body: JSON.stringify(input),
      signal,
    });
  }

  credential(
    input: { challengeId: string; subject: string; opening: string; ownershipProof: string },
    signal?: AbortSignal,
  ) {
    return this.request<CredentialResponse>("v1/credentials", {
      method: "POST",
      body: JSON.stringify(input),
      signal,
    });
  }

  private async request<T>(path: string, options: RequestInit): Promise<T> {
    const headers = new Headers(options.headers);
    if (options.body !== undefined) headers.set("Content-Type", "application/json");
    const response = await fetch(new URL(path, this.baseUrl), {
      ...options,
      headers,
      credentials: "omit",
      redirect: "error",
    });
    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      if (isApiErrorBody(payload)) {
        throw new IssuerApiError(response.status, payload.error, payload.message, payload.retryable);
      }
      throw new IssuerApiError(response.status, "issuer_error", "The issuer rejected the request.", response.status >= 500);
    }
    if (payload === null) throw new Error("The issuer returned an invalid response.");
    return payload as T;
  }
}

/**
 * Obtains a Google ID token whose `nonce` claim is exactly `nonce`.
 *
 * In a web client, implement this with Google Identity Services: `google.accounts.id.initialize`
 * with `client_id`, `nonce`, `auto_select: false`, and a JavaScript `callback` (no `login_uri`),
 * then return `response.credential`. Keep the token in memory only.
 */
export interface GoogleTokenSource {
  getIdToken(request: { clientId: string; nonce: string }): Promise<string>;
}

/** The World ID authenticator: it knows the subject per schema and signs WIP-103 proofs. */
export interface WorldIdAuthenticator {
  /** The credential `sub` for this schema (`0x` + 64 hex digits), from the standard derivation. */
  subject(issuerSchemaId: number): Promise<string>;
  /** A standard Base64 CBOR WIP-103-001 ownership proof. */
  ownershipProof(input: { subject: string; nonce: string; context: string }): Promise<string>;
}

/** Proves `proof/evidence` locally. The witness holds the token and salt; never upload it. */
export interface EvidenceProver {
  prove(proverToml: string): Promise<EvidenceProof>;
}

/** The shared Rust runtime (WASM in browsers, WASM or native in Node/Bun). */
export interface EvidenceRuntime {
  evidenceWitness(request: EvidenceWitnessRequest): Promise<EvidenceWitness>;
  evidenceStatement(proof: EvidenceProof): Promise<{ statement: EvidenceStatement; evidenceDigest: string }>;
  ownershipContext(input: { deployment: string; operation: Operation; issuerSchemaId: number; evidenceDigest: string }): Promise<string>;
  checkCredential(input: {
    credential: string;
    issuer: PublicKeyCoords;
    issuerSchemaId: number;
    subject: string;
    email: string;
    emailSalt: string;
    verifiedAt: number;
  }): Promise<unknown>;
}

export interface EvidenceWitnessRequest {
  token: string;
  modulus: string;
  clientId: string;
  workCommitment: string;
  schoolCommitment: string;
  nonceSecret: string;
  emailSalt: string;
}

export interface EvidenceWitness {
  proverToml: string;
  statement: EvidenceStatement;
  email: string;
}

/** Thrown when the account fits a category whose subject this sign-in did not bind. */
export class SignInRestartRequired extends Error {
  constructor(readonly category: Category) {
    super(`This sign-in did not prepare a ${category} credential. Sign in again for ${category}.`);
    this.name = "SignInRestartRequired";
  }
}

/** Handle for a single sign-in. Witness inputs and slot openings stay private to the client. */
export interface SignIn {
  readonly operation: Operation;
  /** Domain and normalized `hd` read from the locally verified token. */
  readonly domain: string;
  readonly hd: string;
}

interface Slot {
  subject: string;
  opening: string;
  commitment: string;
}

interface ProvenEvidence {
  evidence: EvidenceProof;
  statement: EvidenceStatement;
  evidenceDigest: string;
  email: string;
  emailSalt: string;
  proveMs: number;
}

export interface ClientOptions {
  issuer: EmailIssuer;
  google: GoogleTokenSource;
  authenticator: WorldIdAuthenticator;
  prover: EvidenceProver;
  runtime: EvidenceRuntime;
  /** Trusted Google keys. Default: Google's JWKS. Never take a key URL from the token. */
  googleKeys?: () => Promise<JWK[]>;
  /** Pinned values the issuer metadata must match, from the wallet's release config. */
  expected?: { deployment?: string; googleClientId?: string; issuer?: PublicKeyCoords };
  now?: () => number;
}

/** Runs the client side of the flow. Each method is one step the UI can show. */
export class EmailCredentialClient {
  private metadataCache?: IssuerMetadata;
  private readonly signIns = new WeakMap<SignIn, {
    slots: Partial<Record<Category, Slot>>;
    inputs: EvidenceWitnessRequest | ProvenEvidence;
  }>();

  constructor(private readonly options: ClientOptions) {}

  async metadata(): Promise<IssuerMetadata> {
    if (this.metadataCache) return this.metadataCache;
    const meta = await this.options.issuer.metadata();
    const expected = this.options.expected ?? {};
    if (
      (expected.deployment && meta.deployment !== expected.deployment) ||
      (expected.googleClientId && meta.googleClientId !== expected.googleClientId) ||
      (expected.issuer && (meta.issuer.x !== expected.issuer.x || meta.issuer.y !== expected.issuer.y))
    ) {
      throw new Error("The issuer configuration does not match the pinned release.");
    }
    if (!meta.googleClientId) throw new Error("The issuer has no Google client configured.");
    this.metadataCache = meta;
    return meta;
  }

  /**
   * Binds independently blinded slots and fresh randomness into the nonce, then signs in once.
   * Prepare both categories to route after sign-in without a second login.
   */
  async signIn(input: { categories: Category[]; operation?: Operation }): Promise<SignIn> {
    const meta = await this.metadata();
    const slots: Partial<Record<Category, Slot>> = {};
    for (const category of new Set(input.categories)) {
      const schema = meta.schemas[category];
      const subject = await this.options.authenticator.subject(schema);
      const opening = randomHex(32);
      const commitment = await slotCommitment(schema, subject, opening);
      slots[category] = { subject, opening, commitment };
    }
    if (!slots.work && !slots.school) throw new Error("Prepare at least one category.");

    const workCommitment = slots.work?.commitment ?? ZERO_FIELD;
    const schoolCommitment = slots.school?.commitment ?? ZERO_FIELD;
    const nonceSecret = randomHex(32);
    const nonce = await oidcNonce(workCommitment, schoolCommitment, nonceSecret);
    const clientId = meta.googleClientId!;
    const token = await this.options.google.getIdToken({ clientId, nonce });
    const { claims, modulus } = await this.verifyToken(token, clientId, nonce);
    const email = String(claims.email);
    const domain = email.slice(email.lastIndexOf("@") + 1).toLowerCase();
    const hd = String(claims.hd).toLowerCase();
    const signIn = Object.freeze({ operation: input.operation ?? "enroll", domain, hd });
    this.signIns.set(signIn, {
      slots,
      inputs: { token, modulus, clientId, workCommitment, schoolCommitment, nonceSecret, emailSalt: randomField() },
    });
    return signIn;
  }

  private async prove(inputs: EvidenceWitnessRequest): Promise<ProvenEvidence> {
    const { runtime } = this.options;
    const witness = await runtime.evidenceWitness(inputs);
    const started = performance.now();
    const evidence = await this.options.prover.prove(witness.proverToml);
    const proveMs = performance.now() - started;
    const { statement, evidenceDigest } = await runtime.evidenceStatement(evidence);
    const keys = Object.keys(witness.statement) as (keyof EvidenceStatement)[];
    if (
      statement.workCommitment !== inputs.workCommitment ||
      statement.schoolCommitment !== inputs.schoolCommitment ||
      keys.length !== Object.keys(statement).length ||
      keys.some((key) => statement[key] !== witness.statement[key])
    ) {
      throw new Error("The proof does not have the expected statement.");
    }
    return { evidence, statement, evidenceDigest, email: witness.email, emailSalt: inputs.emailSalt, proveMs };
  }

  /** On `category_required`, call again with the same sign-in and an explicit preference. */
  async issue(signIn: SignIn, preferredCategory?: Category): Promise<StoredEmailCredential & { timings: Timings }> {
    const state = this.signIns.get(signIn);
    if (!state) throw new Error("This sign-in was already used. Sign in again.");
    const { operation } = signIn;
    if (operation !== "enroll") {
      if (!preferredCategory) throw new Error("Renew and reissue require an explicit category.");
      if (!state.slots[preferredCategory]) throw new SignInRestartRequired(preferredCategory);
    }
    // Claim the sign-in before any await. Only a routing choice can reopen it, without the witness.
    this.signIns.delete(signIn);
    const { runtime, issuer } = this.options;
    const meta = await this.metadata();
    const proof = "token" in state.inputs ? await this.prove(state.inputs) : state.inputs;
    const { evidence, statement, evidenceDigest, email, emailSalt, proveMs } = proof;
    let challenge: Challenge;
    try {
      challenge = await issuer.challenge({ operation, preferredCategory, evidence });
    } catch (error) {
      if (error instanceof IssuerApiError && error.status === 422 && error.code === "category_required") {
        this.signIns.set(signIn, { slots: state.slots, inputs: proof });
      }
      throw error;
    }
    const { category } = challenge;
    if (
      (category !== "work" && category !== "school") ||
      challenge.operation !== operation ||
      (operation !== "enroll" && category !== preferredCategory) ||
      challenge.issuerSchemaId !== meta.schemas[category]
    ) throw new Error("The issuer challenge does not match the requested operation or schema.");
    const slot = state.slots[category];
    if (!slot) throw new SignInRestartRequired(category);
    const { subject, opening } = slot;
    const issuerSchemaId = meta.schemas[category];
    const context = await runtime.ownershipContext({
      deployment: meta.deployment,
      operation,
      issuerSchemaId,
      evidenceDigest,
    });
    if (challenge.context !== context) {
      throw new Error("The issuer challenge is not bound to this evidence.");
    }
    const ownershipStarted = performance.now();
    const ownershipProof = await this.options.authenticator.ownershipProof({
      subject,
      nonce: challenge.nonce,
      context: challenge.context,
    });
    const ownershipMs = performance.now() - ownershipStarted;

    const issued = await issuer.credential({
      challengeId: challenge.challengeId,
      subject,
      opening,
      ownershipProof,
    });
    if (issued.operation !== operation || issued.category !== category || issued.issuerSchemaId !== issuerSchemaId) {
      throw new Error("The credential response does not match the challenge.");
    }
    await runtime.checkCredential({
      credential: issued.credential,
      issuer: meta.issuer,
      issuerSchemaId,
      subject,
      email,
      emailSalt,
      verifiedAt: statement.verifiedAt,
    });
    return {
      binding: "world-id",
      provider: "google",
      environment: meta.environment,
      category: issued.category,
      issuerSchemaId,
      operation: issued.operation,
      organization: issued.organization,
      email,
      domain: statement.domain,
      hd: statement.hd,
      emailSalt,
      credential: issued.credential,
      issuer: meta.issuer,
      verifiedAt: statement.verifiedAt,
      policyVersion: meta.policyVersion,
      timings: { proveMs, ownershipMs },
    };
  }

  private async verifyToken(token: string, clientId: string, nonce: string) {
    const { kid, alg } = decodeProtectedHeader(token);
    const keys = await (this.options.googleKeys ?? googleKeys(GOOGLE_JWKS_URL))();
    const jwk = keys.find(
      (key) => key.kid === kid && key.kty === "RSA" && key.e === "AQAB" && (key.alg ?? "RS256") === "RS256",
    );
    if (alg !== "RS256" || !jwk?.n) throw new Error("The Google signing key is not trusted.");
    const { payload } = await jwtVerify(token, await importJWK({ ...jwk, alg: "RS256" }), {
      issuer: GOOGLE_ISSUERS,
      audience: clientId,
      algorithms: ["RS256"],
      currentDate: this.options.now ? new Date(this.options.now() * 1000) : undefined,
    });
    checkClaims(payload, clientId, nonce);
    return { claims: payload, modulus: jwk.n };
  }
}

export interface Timings {
  proveMs: number;
  ownershipMs: number;
}

function checkClaims(payload: JWTPayload, clientId: string, nonce: string) {
  if (
    payload.nonce !== nonce ||
    payload.email_verified !== true ||
    typeof payload.email !== "string" ||
    typeof payload.hd !== "string" ||
    payload.hd.length === 0 ||
    (payload.azp !== undefined && payload.azp !== clientId) ||
    typeof payload.sub !== "string" ||
    payload.sub.length === 0
  ) {
    throw new Error("Use a verified Google Workspace account and sign in again.");
  }
}

/** Trusted Google keys from a fixed JWKS URL. */
export function googleKeys(url: string): () => Promise<JWK[]> {
  return async () => {
    const response = await fetch(url, { redirect: "error" });
    if (!response.ok) throw new Error("The Google signing keys are unavailable.");
    return ((await response.json()) as { keys?: JWK[] }).keys ?? [];
  };
}

const ZERO_FIELD = "0x" + "00".repeat(32);

/** Bind a schema and subject to a private random 32-byte opening. */
export async function slotCommitment(schema: number, subject: string, opening: string) {
  if (!Number.isSafeInteger(schema) || schema < 0) throw new Error("Invalid schema.");
  const schemaBytes = new Uint8Array(8);
  new DataView(schemaBytes.buffer).setBigUint64(0, BigInt(schema), false);
  if (subject === ZERO_FIELD) throw new Error("Invalid subject.");
  const digest = await sha256(
    new TextEncoder().encode("world-id/email-slot/v1"),
    schemaBytes,
    fieldBytes(subject),
    hexBytes(opening, 32),
  );
  return "0x00" + toHex(digest.subarray(0, 31));
}

/** `base64url(SHA-256(NONCE_LABEL || work || school || secret))`; an absent slot is zero. */
export async function oidcNonce(work: string, school: string, secretHex: string) {
  const digest = await sha256(
    new TextEncoder().encode(NONCE_LABEL),
    fieldBytes(work),
    fieldBytes(school),
    hexBytes(secretHex, 32),
  );
  return base64urlEncode(digest);
}

async function sha256(...parts: Uint8Array[]) {
  const preimage = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    preimage.set(part, offset);
    offset += part.length;
  }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", preimage));
}

function fieldBytes(value: string) {
  if (!/^0x[0-9a-f]{64}$/.test(value) || BigInt(value) >= BN254_FIELD_MODULUS) throw new Error("Invalid field.");
  return hexBytes(value.slice(2), 32);
}

function hexBytes(hex: string, length: number) {
  if (!new RegExp(`^[0-9a-f]{${length * 2}}$`).test(hex)) throw new Error("Invalid hex value.");
  return Uint8Array.from(hex.match(/../g)!, (byte) => parseInt(byte, 16));
}

function randomHex(length: number) {
  return toHex(crypto.getRandomValues(new Uint8Array(length)));
}

function toHex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Uniform non-zero BN254 field element by rejection sampling, `0x` + 64 hex digits. */
export function randomField(): string {
  for (;;) {
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    bytes[0]! &= 0x3f;
    const value = BigInt(`0x${toHex(bytes)}`);
    if (value !== 0n && value < BN254_FIELD_MODULUS) return `0x${value.toString(16).padStart(64, "0")}`;
  }
}

function base64urlEncode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function isApiErrorBody(value: unknown): value is ApiErrorBody {
  return (
    value !== null &&
    typeof value === "object" &&
    typeof (value as ApiErrorBody).error === "string" &&
    typeof (value as ApiErrorBody).message === "string" &&
    typeof (value as ApiErrorBody).retryable === "boolean"
  );
}
