import {
  encodeCredentialBase64,
  type ApiErrorBody,
  type Category,
  type EnrollmentChallenge,
  type Environment,
  type IssuanceRecord,
  type IssuedCredentialResult,
  type Operation,
  type Provider,
  type PublicKeyCoords,
  type SubjectsInput,
} from "./types";

export interface Enrollment {
  id: string;
  verifier: string;
}

export interface EnrollOptions {
  returnUrl: string;
  subjects: SubjectsInput;
  provider?: Provider;
  preferredCategory?: Category;
  operation?: Operation;
}

export interface IssuerMetadata {
  enabled: boolean;
  environment: Environment;
  schemas: {
    work: number;
    school: number;
  };
  policyVersion: number;
  credentialTtlSeconds: number;
  providers: Provider[];
  issuer: PublicKeyCoords;
  googleClientId: string | null;
}

export interface AuthorizeResult {
  authorizationUrl: string;
  expiresAt: string;
}

export interface CredentialAccepted {
  status: "processing";
  category: Category;
  issuerSchemaId: number;
  retryAfterMs: number;
}

export type EnrollmentStatus =
  | { status: "created"; expiresAt: string }
  | { status: "authorizing"; expiresAt: string }
  // Email-derived details (category, organization) come from `challenge()`, which needs the
  // callback code from the return redirect.
  | { status: "ready"; operation: Operation; expiresAt: string }
  | {
      status: "processing";
      category: Category;
      issuerSchemaId: number;
      retryAfterMs: number;
    }
  | { status: "completed"; result: IssuedCredentialResult }
  | ({ status: "failed" } & ApiErrorBody);

/** Query parameters the issuer appends to `returnUrl` after Google sign-in. */
export type SignInCallback =
  | { status: "ready"; category: Category; callbackCode: string }
  | { status: "cancelled" }
  | { status: "failed"; error: string; category?: Category };

/**
 * Parses the return redirect that the wallet's own auth session (ASWebAuthenticationSession,
 * Custom Tabs, or a Universal Link / App Link) received. Pass `callbackCode` to `challenge()`.
 */
export function parseSignInCallback(returnUrl: string | URL): SignInCallback {
  const params = new URL(returnUrl).searchParams;
  const status = params.get("status");
  const category = params.get("category");
  const isCategory = (value: string | null): value is Category =>
    value === "work" || value === "school";
  if (params.get("provider") !== "google") {
    throw new Error("The return URL is not a Google sign-in callback.");
  }
  if (status === "ready") {
    const callbackCode = params.get("callbackCode");
    if (!callbackCode || !isCategory(category)) {
      throw new Error("The sign-in callback is missing its callback code or category.");
    }
    return { status, category, callbackCode };
  }
  if (status === "cancelled") {
    return { status };
  }
  if (status === "failed") {
    return {
      status,
      error: params.get("error") ?? "provider_error",
      ...(isCategory(category) ? { category } : {}),
    };
  }
  throw new Error("The sign-in callback has an unknown status.");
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

const DEFAULT_POLL_TIMEOUT_MS = 330_000;
const MIN_POLL_INTERVAL_MS = 100;
const MAX_POLL_INTERVAL_MS = 5_000;

export class EmailIssuer {
  private readonly baseUrl: string;

  constructor(readonly url: string) {
    this.baseUrl = url.endsWith("/") ? url : `${url}/`;
  }

  metadata(signal?: AbortSignal) {
    return this.request<IssuerMetadata>("v1/issuer", { signal });
  }

  issuanceRecord(id: string, signal?: AbortSignal) {
    return this.request<IssuanceRecord>(`v1/issuances/${encodeURIComponent(id)}`, { signal });
  }

  async enroll(
    options: EnrollOptions,
    signal?: AbortSignal,
  ): Promise<Enrollment & { authorizeUrl: string; expiresAt: string }> {
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const digestBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const codeChallenge = base64url(new Uint8Array(digestBuffer));

    const body = {
      provider: options.provider ?? "google",
      returnUrl: options.returnUrl,
      codeChallenge,
      subjects: options.subjects,
      preferredCategory: options.preferredCategory,
      operation: options.operation ?? "enroll",
    };

    const response = await this.request<{ id: string; authorizeUrl: string; expiresAt: string }>(
      "v1/enrollments",
      {
        method: "POST",
        body: JSON.stringify(body),
        signal,
      },
    );
    return { ...response, verifier };
  }

  authorize(enrollment: Enrollment, signal?: AbortSignal) {
    return this.session<AuthorizeResult>(enrollment, "/authorize", "POST", undefined, signal);
  }

  status(enrollment: Enrollment, signal?: AbortSignal) {
    return this.session<EnrollmentStatus>(enrollment, "", "GET", undefined, signal);
  }

  /** `callbackCode` comes from the return redirect; see `parseSignInCallback`. */
  challenge(enrollment: Enrollment, callbackCode: string, signal?: AbortSignal) {
    return this.session<EnrollmentChallenge>(
      enrollment,
      "/challenge",
      "POST",
      { callbackCode },
      signal,
    );
  }

  submitCredential(
    enrollment: Enrollment,
    submission: { subject: string; proof: string },
    signal?: AbortSignal,
  ) {
    return this.session<CredentialAccepted>(enrollment, "/credential", "POST", submission, signal);
  }

  async pollCredential(
    enrollment: Enrollment,
    signal?: AbortSignal,
    options: { timeoutMs?: number } = {},
  ): Promise<IssuedCredentialResult> {
    const deadline = Date.now() + (options.timeoutMs ?? DEFAULT_POLL_TIMEOUT_MS);

    for (;;) {
      signal?.throwIfAborted();
      const current = await this.status(enrollment, signal);
      if (current.status === "completed") {
        return current.result;
      }
      if (current.status === "failed") {
        throw new IssuerApiError(
          current.retryable ? 503 : 400,
          current.error,
          current.message,
          current.retryable,
        );
      }
      if (current.status !== "processing") {
        throw new IssuerApiError(
          409,
          "unexpected_enrollment_status",
          `Unexpected enrollment status: ${current.status}.`,
          false,
        );
      }
      if (Date.now() >= deadline) {
        throw new IssuerApiError(
          504,
          "issuance_timeout",
          "Timed out waiting for credential issuance to finish.",
          true,
        );
      }
      const delayMs = clampDelay(current.retryAfterMs);
      await sleepWithAbort(Math.min(delayMs, Math.max(0, deadline - Date.now())), signal);
    }
  }

  async issue(
    enrollment: Enrollment,
    submission: { subject: string; proof: string },
    signal?: AbortSignal,
  ): Promise<IssuedCredentialResult> {
    const accepted = await this.submitCredential(enrollment, submission, signal);
    await sleepWithAbort(clampDelay(Math.min(accepted.retryAfterMs, 500)), signal);
    return this.pollCredential(enrollment, signal);
  }

  private session<T>(
    enrollment: Enrollment,
    path: string,
    method: string,
    body?: unknown,
    signal?: AbortSignal,
  ) {
    return this.request<T>(`v1/enrollments/${encodeURIComponent(enrollment.id)}${path}`, {
      method,
      headers: { Authorization: `Bearer ${enrollment.verifier}` },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  }

  private async request<T>(path: string, options: RequestInit): Promise<T> {
    const headers = new Headers(options.headers);
    if (options.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const response = await fetch(new URL(path, this.baseUrl), {
      ...options,
      credentials: "omit",
      headers,
    });
    const payload = await readJsonBody(response);
    if (!response.ok) {
      if (isApiErrorBody(payload)) {
        throw new IssuerApiError(response.status, payload.error, payload.message, payload.retryable);
      }
      throw new IssuerApiError(
        response.status,
        "issuer_error",
        "The email issuer rejected the request.",
        response.status >= 500,
      );
    }
    return payload as T;
  }
}

function isApiErrorBody(value: unknown): value is ApiErrorBody {
  return (
    value !== null &&
    typeof value === "object" &&
    "error" in value &&
    typeof value.error === "string" &&
    "message" in value &&
    typeof value.message === "string" &&
    "retryable" in value &&
    typeof value.retryable === "boolean"
  );
}

function clampDelay(ms: number): number {
  if (!Number.isFinite(ms)) return 1000;
  return Math.max(MIN_POLL_INTERVAL_MS, Math.min(MAX_POLL_INTERVAL_MS, Math.round(ms)));
}

function abortError(signal?: AbortSignal): Error {
  return signal?.reason instanceof Error ? signal.reason : new Error("Aborted.");
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    signal?.throwIfAborted();
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(abortError(signal));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function readJsonBody(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    if (response.ok) {
      throw new Error("The email issuer returned an invalid response.");
    }
    return null;
  }
}

function base64url(bytes: Uint8Array): string {
  return encodeCredentialBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
