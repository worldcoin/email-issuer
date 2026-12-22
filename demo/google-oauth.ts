import { createHash, randomBytes } from "node:crypto";
import type { GoogleTokenSource } from "../sdk/client";

interface DesktopOptions {
  clientSecret?: string;
  showUrl: (url: string) => void;
  timeoutMs?: number;
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
}

/** Desktop authorization code flow. The SDK verifies the returned ID token and nonce. */
export class GoogleDesktopOAuth implements GoogleTokenSource {
  constructor(private readonly options: DesktopOptions) {}

  async getIdToken({ clientId, nonce }: { clientId: string; nonce: string }): Promise<string> {
    const state = randomBytes(32).toString("base64url");
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    let finish!: (code: string | null) => void;
    const callback = new Promise<string | null>((resolve) => { finish = resolve; });
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      development: false,
      idleTimeout: 2,
      fetch(request) {
        const url = new URL(request.url);
        if (url.origin !== redirect.origin || url.pathname !== redirect.pathname) return new Response(null, { status: 404 });
        if (request.method !== "GET") return new Response(null, { status: 405 });
        const params = url.searchParams;
        if (params.getAll("state").length !== 1 || params.get("state") !== state) {
          return new Response(null, { status: 400 });
        }
        const code = !params.has("error") && params.getAll("code").length === 1 ? params.get("code") : null;
        finish(code);
        return new Response("Return to the terminal. You can close this tab.", {
          status: code ? 200 : 400,
          headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", Connection: "close" },
        });
      },
    });
    const redirect = new URL(`http://127.0.0.1:${server.port}/oauth2callback`);
    const timer = setTimeout(() => finish(null), this.options.timeoutMs ?? 180_000);
    let code: string | null;
    try {
      const params = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirect.href,
        response_type: "code",
        scope: "openid email",
        prompt: "select_account",
        state,
        nonce,
        code_challenge: challenge,
        code_challenge_method: "S256",
      });
      this.options.showUrl(`https://accounts.google.com/o/oauth2/v2/auth?${params}`);
      code = await callback;
    } finally {
      clearTimeout(timer);
      // Stop accepting connections but let the callback response reach the browser.
      server.stop();
    }
    if (!code) throw new Error("Google sign-in cancelled or timed out.");

    const body = new URLSearchParams({
      code,
      code_verifier: verifier,
      client_id: clientId,
      redirect_uri: redirect.href,
      grant_type: "authorization_code",
    });
    if (this.options.clientSecret) body.set("client_secret", this.options.clientSecret);
    try {
      const exchange = this.options.fetch ?? fetch;
      const response = await exchange("https://oauth2.googleapis.com/token", {
        method: "POST",
        body,
        redirect: "error",
        credentials: "omit",
        signal: AbortSignal.timeout(30_000),
      });
      if (response.ok) {
        const result = await response.json() as { id_token?: unknown; error?: unknown };
        if (!result.error && typeof result.id_token === "string" && result.id_token) return result.id_token;
      }
    } catch {
      // Never propagate transport diagnostics or partial response bodies.
    }
    throw new Error("Google token exchange failed.");
  }
}
