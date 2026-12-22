import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { EmailCredentialClient, EmailIssuer } from "../sdk/client";
import { PATHS, ProveKitCliProver, SyntheticGoogle, TestAuthenticator } from "../sdk/local";
import { wasmRuntime } from "../sdk/runtime";
import { GoogleDesktopOAuth } from "./google-oauth";
import { GoogleWeb } from "./google-web";
import { testIssuer } from "./local-issuer";

const request = { clientId: "desktop.apps.googleusercontent.com", nonce: "sdk-nonce" };

test("Web popup hands one token to the native client and returns only the verified category", async () => {
  const web = new GoogleWeb("test.example");
  const token = web.getIdToken(request);
  const origin = "http://localhost:4173";
  try {
    const page = await fetch(origin);
    expect(page.headers.get("cache-control")).toBe("no-store");
    const config = JSON.parse((await page.text()).match(/const config = (.*);/)![1]!);
    expect(config.nonce).toBe(request.nonce);
    expect(config.clientId).toBe(request.clientId);
    const submit = (from: string, csrf: string) => fetch(`${origin}/prove`, {
      method: "POST", body: "fake.id.token",
      headers: { origin: from, "x-wallet-request": csrf, "content-type": "application/jwt" },
    });
    expect((await submit("https://other.example", config.csrf)).status).toBe(403);
    expect((await submit(origin, "wrong")).status).toBe(403);
    const response = submit(origin, config.csrf);
    expect(await token).toBe("fake.id.token");
    expect((await submit(origin, config.csrf)).status).toBe(400);
    await web.finish("school");
    expect(await (await response).json()).toEqual({ category: "school" });
  } finally {
    await web.finish(null);
  }
});

function start(exchange: () => Promise<Response>, timeoutMs = 3000) {
  let auth!: URL;
  const source = new GoogleDesktopOAuth({
    showUrl: (url) => { auth = new URL(url); },
    fetch: exchange,
    timeoutMs,
  });
  const token = source.getIdToken(request);
  const redirect = auth.searchParams.get("redirect_uri")!;
  const state = auth.searchParams.get("state")!;
  return { token, redirect, state };
}

test("only GET with one matching state and the exact callback path redeems a code", async () => {
  const exchanges: { url: string; init: RequestInit }[] = [];
  let auth!: URL;
  const source = new GoogleDesktopOAuth({
    showUrl: (url) => { auth = new URL(url); },
    fetch: async (url, init) => {
      exchanges.push({ url, init });
      return Response.json({ id_token: "mock-id", access_token: "ignored" });
    },
  });
  const token = source.getIdToken(request);
  const q = auth.searchParams;
  const redirect = q.get("redirect_uri")!;
  const state = q.get("state")!;
  expect(auth.origin + auth.pathname).toBe("https://accounts.google.com/o/oauth2/v2/auth");
  expect(redirect).toMatch(/^http:\/\/127\.0\.0\.1:[1-9]\d*\/oauth2callback$/);
  expect(state).toMatch(/^[\w-]{43}$/);
  expect(q.get("client_id")).toBe(request.clientId);
  expect(q.get("response_type")).toBe("code");
  expect(q.get("nonce")).toBe(request.nonce);
  expect(q.get("scope")).toBe("openid email");
  expect(q.get("code_challenge_method")).toBe("S256");
  expect(q.has("client_secret") || q.has("code_verifier")).toBe(false);

  const valid = `${redirect}?state=${state}&code=mock-code`;
  expect((await fetch(valid, { method: "POST" })).status).toBe(405);
  expect((await fetch(valid.replace("oauth2callback", "other"))).status).toBe(404);
  expect((await fetch(`${redirect}?code=x`)).status).toBe(400);
  expect((await fetch(`${redirect}?state=wrong&code=x`)).status).toBe(400);
  expect((await fetch(`${valid}&state=wrong`)).status).toBe(400);
  expect(exchanges).toHaveLength(0);
  const response = await fetch(valid);
  expect(response.status).toBe(200);
  expect(await response.text()).not.toContain("mock-code");
  expect(await token).toBe("mock-id");
  expect(exchanges).toHaveLength(1);
  const { url, init } = exchanges[0]!;
  expect(url).toBe("https://oauth2.googleapis.com/token");
  expect(init.method).toBe("POST");
  expect(init.redirect).toBe("error");
  const body = init.body as URLSearchParams;
  expect(body.get("client_id")).toBe(request.clientId);
  expect(body.get("grant_type")).toBe("authorization_code");
  expect(body.get("redirect_uri")).toBe(redirect);
  expect(body.get("code")).toBe("mock-code");
  expect(body.has("client_secret")).toBe(false);
  const verifier = body.get("code_verifier")!;
  expect(verifier).toMatch(/^[\w-]{43}$/);
  expect(q.get("code_challenge")).toBe(createHash("sha256").update(verifier).digest("base64url"));
});

test("timeout closes the listener; denial and ambiguous codes never reach Google", async () => {
  let exchanged = false;
  const exchange = async () => { exchanged = true; return Response.json({}); };
  const stalled = start(exchange, 30);
  await expect(stalled.token).rejects.toThrow("timed out");
  await expect(fetch(stalled.redirect)).rejects.toThrow();
  for (const params of ["error=access_denied&error_description=private", "code=a&code=b", "code="]) {
    const { token, redirect, state } = start(exchange);
    expect(state).not.toBe(stalled.state);
    const rejected = token.catch((error: Error) => error.message);
    const response = await fetch(`${redirect}?state=${state}&${params}`);
    expect(await rejected).toBe("Google sign-in cancelled or timed out.");
    expect(response.status).toBe(400);
    expect(await response.text()).not.toContain("private");
  }
  expect(exchanged).toBe(false);
});

test("exchange errors and invalid token responses are sanitized", async () => {
  for (const exchange of [
    async () => { throw new Error("private transport error"); },
    async () => new Response("private error", { status: 400 }),
    async () => Response.json({ access_token: "private" }),
  ]) {
    const { token, redirect, state } = start(exchange);
    const rejected = token.catch((error: Error) => error.message);
    await fetch(`${redirect}?state=${state}&code=mock`);
    expect(await rejected).toBe("Google token exchange failed.");
  }
});

test("simulated Google Desktop callback through local proofs and real issuer", async () => {
  const google = await SyntheticGoogle.create({ email: "test@acme.example", hd: "acme.example", sub: "test" });
  const authenticator = new TestAuthenticator({
    holderSeed: Array(32).fill(1),
    leafIndex: 101,
    factors: { 65001: "0x" + "01".repeat(32), 65002: "0x" + "02".repeat(32) },
  });
  const issuer = await testIssuer({
    port: 4199,
    clientId: request.clientId,
    googleKeys: () => [google.jwk],
    validRoots: new Set([await authenticator.registryRoot()]),
  });
  try {
    let nonce!: string;
    let browser!: Promise<Response>;
    const client = new EmailCredentialClient({
      issuer: new EmailIssuer(issuer.url),
      authenticator,
      prover: new ProveKitCliProver(),
      runtime: await wasmRuntime(await Bun.file(PATHS.wasm).arrayBuffer()),
      googleKeys: google.keys,
      expected: { googleClientId: request.clientId },
      google: new GoogleDesktopOAuth({
        showUrl(url) {
          const q = new URL(url).searchParams;
          nonce = q.get("nonce")!;
          browser = fetch(`${q.get("redirect_uri")}?state=${q.get("state")}&code=mock`);
        },
        fetch: async () => Response.json({ id_token: await google.getIdToken({ clientId: request.clientId, nonce }) }),
      }),
    });
    const signIn = await client.signIn({ categories: ["work", "school"] });
    expect((await browser).status).toBe(200);
    const stored = await client.issue(signIn, "work");
    expect(stored.category).toBe("work");
    expect(issuer.rootChecks).toContain(await authenticator.registryRoot());
  } finally {
    await issuer.close();
  }
}, 600_000);
