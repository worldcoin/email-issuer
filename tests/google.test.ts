import { afterAll, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { testIssuer } from "./support";

const wallet = "http://localhost:4194/email-poc";
const app = await testIssuer(4192, wallet);
afterAll(app.close);

async function start() {
  const verifier = randomBytes(32).toString("base64url");
  const response = await fetch(`${app.url}/v1/enrollments`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: new URL(wallet).origin,
    },
    body: JSON.stringify({
      returnUrl: wallet,
      codeChallenge: createHash("sha256").update(verifier).digest("base64url"),
      subject: "0x" + "01".repeat(32),
    }),
  });
  expect(response.status).toBe(200);
  const enrollment = (await response.json()) as { id: string; authorizationUrl: string };
  expect((await fetch(enrollment.authorizationUrl, { redirect: "manual" })).status).toBe(405);

  const authorization = await fetch(enrollment.authorizationUrl, {
    method: "POST",
    body: new URLSearchParams({ verifier }),
    headers: { Origin: new URL(wallet).origin },
    redirect: "manual",
  });
  const auth = new URL(authorization.headers.get("Location")!);
  const cookie = authorization.headers.get("Set-Cookie")!.split(";")[0]!;

  const callback = (overrides: Record<string, unknown> = {}) => {
    const url = new URL(auth.searchParams.get("redirect_uri")!);
    url.searchParams.set("state", auth.searchParams.get("state")!);
    const encodedPayload = Buffer.from(
      JSON.stringify({
        nonce: auth.searchParams.get("nonce"),
        challenge: auth.searchParams.get("code_challenge"),
        ...overrides,
      }),
    ).toString("base64url");
    url.searchParams.set("code", encodedPayload);
    return url;
  };

  const request = (path = "", method = "GET", body?: unknown, secret = verifier) =>
    fetch(`${app.url}/v1/enrollments/${enrollment.id}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${secret}`,
        "Content-Type": "application/json",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

  return { enrollment, auth, cookie, callback, request };
}

test("the issuer uses only identity scopes and protects enrollment handoff", async () => {
  const flow = await start();
  expect(flow.auth.searchParams.get("scope")).toBe("openid email");
  expect(flow.auth.searchParams.get("access_type")).toBe("online");
  expect(flow.auth.searchParams.get("code_challenge_method")).toBe("S256");
  expect(flow.auth.searchParams.has("include_granted_scopes")).toBe(false);

  const before = app.exchanges();
  const noCookie = await fetch(flow.callback(), { redirect: "manual" });
  expect(noCookie.headers.get("Location")).toBe(`${wallet}?google=failed`);

  const wrongState = flow.callback();
  wrongState.searchParams.set("state", "wrong");
  await fetch(wrongState, { headers: { Cookie: flow.cookie }, redirect: "manual" });
  expect(app.exchanges()).toBe(before);

  const success = await fetch(flow.callback(), {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  expect(success.headers.get("Location")).toBe(`${wallet}?google=ready`);
  expect(await (await flow.request()).json()).toEqual({ ready: true });
  expect((await flow.request("", "GET", undefined, "wrong".repeat(12))).status).toBe(400);

  const challenge = await (await flow.request("/challenge", "POST", {})).json();
  expect(challenge.nonce).toMatch(/^0x[0-9a-f]{64}$/);
  expect(challenge.context).not.toBe(challenge.nonce);

  const replay = await fetch(flow.callback(), {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  expect(replay.headers.get("Location")).toEndWith("google=failed");
  expect(app.exchanges()).toBe(before + 1);

  const invalid = await flow.request("/credential", "POST", {
    subject: "0x" + "01".repeat(32),
    proof: "AAAA",
  });
  expect(invalid.status).toBe(400);
  expect(await invalid.text()).toContain("Invalid account proof");
  expect((await flow.request("/challenge", "POST", {})).status).toBe(400);
});

const invalidGoogleClaims: Record<string, Record<string, unknown>> = {
  audience: { aud: "another-client" },
  array_audience: { aud: ["browser-test-client", "other-client"] },
  issuer: { iss: "https://attacker.example" },
  nonce: { nonce: "wrong" },
  expiry: { exp: 1 },
  not_before: { nbf: Math.floor(Date.now() / 1000) + 60 },
  future: { iat: Math.floor(Date.now() / 1000) + 3600 },
  old: { iat: Math.floor(Date.now() / 1000) - 600 },
  unverified: { email_verified: false },
  external: { email: "owner@external.example" },
  presenter: { azp: "another-client" },
  malformed: { email: "two@@gmail.com" },
  length: { email: `${"a".repeat(90)}@gmail.com` },
  missing: { sub: null },
};

for (const [name, claims] of Object.entries(invalidGoogleClaims)) {
  test(`rejects an invalid Google ${name}`, async () => {
    const flow = await start();
    const response = await fetch(flow.callback({ claims }), {
      headers: { Cookie: flow.cookie },
      redirect: "manual",
    });
    expect(response.headers.get("Location")).not.toEndWith("google=ready");
    expect((await flow.request()).status).toBe(400);
  });
}

test("accepts a Workspace claim and rejects a forged signature", async () => {
  const good = await start();
  const result = await fetch(
    good.callback({ claims: { email: "Owner+test@EXAMPLE.COM", hd: "workspace.example" } }),
    { headers: { Cookie: good.cookie }, redirect: "manual" },
  );
  expect(result.headers.get("Location")).toEndWith("google=ready");

  const bad = await start();
  const forged = await fetch(bad.callback({ forged: true }), {
    headers: { Cookie: bad.cookie },
    redirect: "manual",
  });
  expect(forged.headers.get("Location")).toEndWith("google=failed");
});

test("rejects an unapproved return URL and browser origin", async () => {
  const rejectedPairs = [
    ["https://attacker.example", wallet],
    [new URL(wallet).origin, "https://attacker.example"],
  ] as const;

  for (const [origin, returnUrl] of rejectedPairs) {
    const response = await fetch(`${app.url}/v1/enrollments`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: origin },
      body: JSON.stringify({
        returnUrl,
        codeChallenge: "x".repeat(43),
        subject: "0x" + "01".repeat(32),
      }),
    });
    expect(response.status).toBe(400);
  }
});

test("cancelled consent clears the attempt", async () => {
  const flow = await start();
  const callback = flow.callback();
  callback.searchParams.set("error", "access_denied");
  const response = await fetch(callback, {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  expect(response.headers.get("Location")).toEndWith("google=cancelled");
  expect((await flow.request()).status).toBe(400);
});
