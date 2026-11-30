import type {
  BindingChallenge,
  Environment,
  IssuanceRecord,
  LiveCredential,
  PublicKeyCoords,
} from "./types";

export interface Enrollment {
  id: string;
  verifier: string;
}

export interface IssuerMetadata {
  enabled: boolean;
  environment: Environment;
  schema: number;
  issuer: PublicKeyCoords;
  googleClientId?: string | null;
}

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
    returnUrl: string,
    subject: string,
    signal?: AbortSignal,
  ): Promise<Enrollment & { authorizationUrl: string }> {
    const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
    const digestBuffer = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    const codeChallenge = base64url(new Uint8Array(digestBuffer));

    const response = await this.request<{ id: string; authorizationUrl: string }>(
      "v1/enrollments",
      {
        method: "POST",
        body: JSON.stringify({ returnUrl, codeChallenge, subject }),
        signal,
      },
    );
    return { ...response, verifier };
  }

  status(enrollment: Enrollment, signal?: AbortSignal) {
    return this.session<{ ready: boolean }>(enrollment, "", "GET", undefined, signal);
  }

  challenge(enrollment: Enrollment, signal?: AbortSignal) {
    return this.session<BindingChallenge>(enrollment, "/challenge", "POST", {}, signal);
  }

  issue(
    enrollment: Enrollment,
    submission: { subject: string; proof: string },
    signal?: AbortSignal,
  ) {
    return this.session<Omit<LiveCredential, "factor">>(
      enrollment,
      "/credential",
      "POST",
      submission,
      signal,
    );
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
      const errorMessage =
        payload && typeof payload === "object" && "error" in payload && typeof payload.error === "string"
          ? payload.error
          : "The email issuer rejected the request.";
      throw new Error(errorMessage);
    }
    return payload as T;
  }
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
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
