import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import type { GoogleTokenSource } from "../sdk/client";
import type { Category } from "../sdk/types";

const origin = "http://localhost:4173";
const google = "https://accounts.google.com/gsi/";

/** One browser sign-in for the native client. The issuer runs on a separate origin. */
export class GoogleWeb implements GoogleTokenSource {
  private readonly result = Promise.withResolvers<Category | null>();
  private server?: Bun.Server<undefined>;

  constructor(private readonly domain: string) {}

  async getIdToken({ clientId, nonce }: { clientId: string; nonce: string }) {
    const token = Promise.withResolvers<string>();
    const csrf = randomBytes(32).toString("base64url");
    const scriptNonce = randomBytes(24).toString("base64");
    const html = readFileSync(import.meta.dir + "/google-web.html", "utf8")
      .replaceAll("SCRIPT_NONCE", scriptNonce)
      .replace("SIGN_IN_CONFIG", () => JSON.stringify({ clientId, nonce, csrf, domain: this.domain }).replaceAll("<", "\\u003c"));
    let used = false;
    const result = this.result.promise;
    this.server = Bun.serve({
      hostname: "127.0.0.1", port: 4173, development: false, maxRequestBodySize: 8192, idleTimeout: 120,
      async fetch(request) {
        const url = new URL(request.url);
        if (url.origin !== origin || request.headers.get("host") !== "localhost:4173" || url.search) return new Response(null, { status: 404 });
        if (request.method === "GET" && url.pathname === "/" && !used) {
          return new Response(html, { headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Connection": "close",
            "Cache-Control": "no-store",
            "Cross-Origin-Opener-Policy": "same-origin-allow-popups",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Content-Security-Policy": `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; script-src 'nonce-${scriptNonce}' ${google}; style-src 'unsafe-inline' ${google}; frame-src ${google}; connect-src 'self' ${google}; img-src data:`,
          } });
        }
        if (request.method !== "POST" || url.pathname !== "/prove" || request.headers.get("origin") !== origin ||
            request.headers.get("x-wallet-request") !== csrf || request.headers.get("content-type") !== "application/jwt") {
          return new Response(null, { status: 403 });
        }
        const jwt = await request.text();
        if (used || !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(jwt)) return new Response(null, { status: 400 });
        used = true;
        token.resolve(jwt);
        const category = await result;
        return Response.json({ category }, { status: category ? 200 : 422, headers: { "Cache-Control": "no-store", "Connection": "close" } });
      },
    });
    console.log(`Open ${origin} in this computer's browser within three minutes.`);
    const timer = setTimeout(() => token.reject(new Error("Google sign-in timed out.")), 180_000);
    return token.promise.finally(() => clearTimeout(timer));
  }

  async finish(category: Category | null) {
    this.result.resolve(category);
    await this.server?.stop(false);
  }
}
