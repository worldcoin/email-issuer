import { afterAll, expect, test } from "bun:test";
import { createHash, randomBytes } from "node:crypto";
import { EmailIssuer, IssuerApiError, parseSignInCallback } from "../sdk/client";
import { testIssuer } from "./support";

const wallet = "http://localhost:4194/email-poc";
const mobileReturn = "worldid://email-callback";
const WORK_SUB = "0x" + "01".repeat(32);
const SCHOOL_SUB = "0x" + "02".repeat(32);
const app = await testIssuer(4192, wallet, undefined, {
  returnUrls: [wallet, mobileReturn],
});
afterAll(app.close);

async function start(
  options: {
    returnUrl?: string;
    subjects?: { work?: string; school?: string };
    preferredCategory?: "work" | "school";
    operation?: "enroll" | "renew" | "reissue";
    omitOrigin?: boolean;
  } = {},
) {
  const verifier = randomBytes(32).toString("base64url");
  const returnUrl = options.returnUrl ?? wallet;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (!options.omitOrigin) {
    headers.Origin = new URL(wallet).origin;
  }

  const response = await fetch(`${app.url}/v1/enrollments`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      provider: "google",
      returnUrl,
      codeChallenge: createHash("sha256").update(verifier).digest("base64url"),
      subjects: options.subjects ?? { work: WORK_SUB, school: SCHOOL_SUB },
      ...(options.preferredCategory ? { preferredCategory: options.preferredCategory } : {}),
      operation: options.operation ?? "enroll",
    }),
  });
  expect(response.status).toBe(201);
  const enrollment = (await response.json()) as {
    id: string;
    authorizeUrl: string;
    expiresAt: string;
  };
  expect((await fetch(enrollment.authorizeUrl, { redirect: "manual" })).status).toBe(405);

  const authResponse = await fetch(enrollment.authorizeUrl, {
    method: "POST",
    headers: { Authorization: `Bearer ${verifier}` },
  });
  expect(authResponse.status).toBe(200);
  const { authorizationUrl } = (await authResponse.json()) as {
    authorizationUrl: string;
    expiresAt: string;
  };

  const started = await fetch(authorizationUrl, { redirect: "manual" });
  expect(started.status).toBe(303);
  const auth = new URL(started.headers.get("Location")!);
  const cookie = started.headers.get("Set-Cookie")!.split(";")[0]!;

  // Single-use handoff link cannot be replayed.
  expect((await fetch(authorizationUrl, { redirect: "manual" })).status).toBe(401);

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

  return { enrollment, verifier, auth, cookie, callback, request };
}

/** Reads the redirect the browser got and splits off the callback code. */
function readyRedirect(response: Response) {
  const location = new URL(response.headers.get("Location")!);
  const callbackCode = location.searchParams.get("callbackCode")!;
  expect(callbackCode).toMatch(/^[A-Za-z0-9_-]{43}$/);
  location.searchParams.delete("callbackCode");
  return { location: location.toString(), callbackCode };
}

test("the issuer uses only identity scopes, protects single-use handoff, and enforces WIP-103 contexts", async () => {
  const flow = await start();
  expect(flow.auth.searchParams.get("scope")).toBe("openid email");
  expect(flow.auth.searchParams.get("access_type")).toBe("online");
  expect(flow.auth.searchParams.get("code_challenge_method")).toBe("S256");
  expect(flow.auth.searchParams.has("include_granted_scopes")).toBe(false);

  const before = app.exchanges();
  const noCookie = await fetch(flow.callback(), { redirect: "manual" });
  expect(noCookie.headers.get("Location")).toBe(
    `${wallet}?provider=google&status=failed&error=invalid_oauth_state`,
  );

  const wrongState = flow.callback();
  wrongState.searchParams.set("state", "wrong");
  await fetch(wrongState, { headers: { Cookie: flow.cookie }, redirect: "manual" });
  expect(app.exchanges()).toBe(before);

  const success = await fetch(flow.callback(), {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  const ready = readyRedirect(success);
  expect(ready.location).toBe(`${wallet}?provider=google&status=ready&category=work`);
  const statusBody = (await (await flow.request()).json()) as Record<string, unknown>;
  expect(statusBody.status).toBe("ready");
  expect(statusBody.operation).toBe("enroll");
  expect((await flow.request("", "GET", undefined, "wrong".repeat(12))).status).toBe(401);

  // The SDK reads the code from the return URL and sends it with the bearer.
  const callback = parseSignInCallback(success.headers.get("Location")!);
  expect(callback).toEqual({ status: "ready", category: "work", callbackCode: ready.callbackCode });
  if (callback.status !== "ready") throw new Error("unreachable");
  const challenge = await new EmailIssuer(app.url).challenge(
    { id: flow.enrollment.id, verifier: flow.verifier },
    callback.callbackCode,
  );
  expect(challenge.category).toBe("work");
  expect(challenge.operation).toBe("enroll");
  expect(challenge.nonce).toMatch(/^0x[0-9a-f]{64}$/);
  expect(challenge.context).toBe(
    "0x" + Buffer.from("email-issuer:enroll:v1").toString("hex").padStart(64, "0"),
  );
  expect(challenge.category).toBe("work");
  expect(challenge.issuerSchemaId).toBe(65001);

  const replay = await fetch(flow.callback(), {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  expect(replay.headers.get("Location")).toContain("status=failed");
  expect(app.exchanges()).toBe(before + 1);

  const invalid = await flow.request("/credential", "POST", {
    subject: WORK_SUB,
    proof: "AAAA",
  });
  expect(invalid.status).toBe(400);
  const invalidBody = (await invalid.json()) as {
    error: string;
    message: string;
    retryable: boolean;
  };
  expect(invalidBody.error).toBe("invalid_ownership_proof");
  expect(invalidBody.retryable).toBe(false);

  // Consumed single-use challenge cannot be reused without requesting a fresh challenge.
  const withoutNewChallenge = await flow.request("/credential", "POST", {
    subject: WORK_SUB,
    proof: "AAAA",
  });
  expect(withoutNewChallenge.status).toBe(400);
  expect(((await withoutNewChallenge.json()) as { error: string }).error).toBe(
    "challenge_required",
  );
});

test("a bearer holder cannot continue an enrollment whose sign-in another browser completed", async () => {
  // The attacker creates the enrollment with their own subjects and keeps the bearer.
  // The victim opens the start link, so the victim's browser holds the OAuth cookie, signs in,
  // and receives the return redirect. The attacker never sees that redirect.
  const victim = await start();
  const victimRedirect = await fetch(victim.callback(), {
    headers: { Cookie: victim.cookie },
    redirect: "manual",
  });
  const victimCode = readyRedirect(victimRedirect).callbackCode;

  // The attacker also completes their own enrollment, so they hold a valid code for it.
  const own = await start();
  const ownCode = readyRedirect(
    await fetch(own.callback(), { headers: { Cookie: own.cookie }, redirect: "manual" }),
  ).callbackCode;

  // Polling with the bearer alone shows that sign-in finished but nothing about the email.
  const status = (await (await victim.request()).json()) as Record<string, unknown>;
  expect(Object.keys(status).sort()).toEqual(["expiresAt", "operation", "status"]);
  expect(JSON.stringify(status)).not.toMatch(/acme|owner|work/i);

  const issuer = new EmailIssuer(app.url);
  const attacker = { id: victim.enrollment.id, verifier: victim.verifier };
  expect((await victim.request("/challenge", "POST")).status).toBe(400);
  expect((await victim.request("/challenge", "POST", {})).status).toBe(422);
  for (const guess of ["", randomBytes(32).toString("base64url"), ownCode]) {
    const error = await issuer.challenge(attacker, guess).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(IssuerApiError);
    expect((error as IssuerApiError).status).toBe(401);
    expect((error as IssuerApiError).code).toBe("invalid_callback_code");
  }
  const proof = await victim.request("/credential", "POST", { subject: WORK_SUB, proof: "AAAA" });
  expect(((await proof.json()) as { error: string }).error).toBe("challenge_required");

  // A leaked code is useless without the bearer, and each code works only for its enrollment.
  const wrongBearer = { id: victim.enrollment.id, verifier: own.verifier };
  const wrongBearerError = await issuer
    .challenge(wrongBearer, victimCode)
    .catch((e: IssuerApiError) => e.code);
  expect(wrongBearerError).toBe("invalid_verifier");
  expect((await issuer.challenge(attacker, victimCode)).category).toBe("work");
  const ownEnrollment = { id: own.enrollment.id, verifier: own.verifier };
  expect((await issuer.challenge(ownEnrollment, ownCode)).category).toBe("work");
});

test("failure redirects never carry a callback code, and a code dies with its enrollment", async () => {
  const flow = await start({ subjects: { work: WORK_SUB } });
  const mismatch = await fetch(
    flow.callback({ claims: { email: "student@stanford.example", hd: "stanford.example" } }),
    { headers: { Cookie: flow.cookie }, redirect: "manual" },
  );
  expect(mismatch.headers.get("Location")).not.toContain("callbackCode");
  const replay = await fetch(flow.callback(), {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  expect(replay.headers.get("Location")).not.toContain("callbackCode");

  // A code from a finished sign-in does not reopen a failed enrollment.
  const other = await start();
  const code = readyRedirect(
    await fetch(other.callback(), { headers: { Cookie: other.cookie }, redirect: "manual" }),
  ).callbackCode;
  const reused = await flow.request("/challenge", "POST", { callbackCode: code });
  expect(reused.status).toBe(409);
  expect(((await reused.json()) as { error: string }).error).toBe("enrollment_not_ready");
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
  missing_hd: { email: "owner@acme.example", hd: null },
  consumer_gmail: { email: "owner@gmail.com", hd: null },
  consumer_gmail_with_hd: { email: "owner@gmail.com", hd: "gmail.com" },
  consumer_googlemail: { email: "owner@googlemail.com", hd: "googlemail.com" },
  not_allowlisted: { email: "owner@unlisted.example", hd: "unlisted.example" },
  empty_before_plus: { email: "+tag@acme.example", hd: "acme.example" },
  presenter: { azp: "another-client" },
  malformed: { email: "two@@acme.example", hd: "acme.example" },
  length: { email: `${"a".repeat(90)}@acme.example`, hd: "acme.example" },
  missing_sub: { sub: null },
};

for (const [name, claims] of Object.entries(invalidGoogleClaims)) {
  test(`rejects an invalid Google ${name}`, async () => {
    const flow = await start();
    const response = await fetch(flow.callback({ claims }), {
      headers: { Cookie: flow.cookie },
      redirect: "manual",
    });
    const location = response.headers.get("Location")!;
    expect(location).toContain("status=failed");
    const status = (await (await flow.request()).json()) as { status: string; error: string };
    expect(status.status).toBe("failed");
    if (name === "not_allowlisted") {
      expect(status.error).toBe("email_not_allowlisted");
    }
    if (name === "consumer_gmail" || name === "consumer_googlemail") {
      expect(status.error).toBe("invalid_email");
    }
  });
}

test("auto-routes school emails, handles dual-list preferredCategory, and redirects to mobile schemes", async () => {
  const autoRouted = await start({
    returnUrl: mobileReturn,
    preferredCategory: "work",
    omitOrigin: true,
  });
  const schoolRedirect = await fetch(
    autoRouted.callback({
      claims: { email: "Student+Fall@STANFORD.EXAMPLE", hd: "stanford.example" },
    }),
    { headers: { Cookie: autoRouted.cookie }, redirect: "manual" },
  );
  const school = readyRedirect(schoolRedirect);
  expect(school.location).toBe(`${mobileReturn}?provider=google&status=ready&category=school`);
  const schoolStatus = (await (
    await autoRouted.request("/challenge", "POST", { callbackCode: school.callbackCode })
  ).json()) as Record<string, unknown>;
  expect(schoolStatus.category).toBe("school");
  expect(schoolStatus.issuerSchemaId).toBe(65002);

  // Dual-list domain honors preferredCategory.
  const dual = await start({ preferredCategory: "school" });
  const dualRedirect = await fetch(
    dual.callback({ claims: { email: "doc@hospital.example", hd: "hospital.example" } }),
    { headers: { Cookie: dual.cookie }, redirect: "manual" },
  );
  const dualReady = readyRedirect(dualRedirect);
  expect(dualReady.location).toBe(`${wallet}?provider=google&status=ready&category=school`);
  const dualChallenge = await dual.request("/challenge", "POST", {
    callbackCode: dualReady.callbackCode,
  });
  const dualBody = (await dualChallenge.json()) as Record<string, unknown>;
  expect(dualBody.category).toBe("school");
  expect(dualBody.issuerSchemaId).toBe(65002);
  expect(dualBody).not.toHaveProperty("categoryMask");

  // Single-category enrollment rejects mismatched category with &category= hint.
  const workOnly = await start({ subjects: { work: WORK_SUB } });
  const mismatch = await fetch(
    workOnly.callback({ claims: { email: "student@stanford.example", hd: "stanford.example" } }),
    { headers: { Cookie: workOnly.cookie }, redirect: "manual" },
  );
  expect(mismatch.headers.get("Location")).toBe(
    `${wallet}?provider=google&status=failed&error=category_mismatch&category=school`,
  );

  // Forged token signature is rejected.
  const bad = await start();
  const forged = await fetch(bad.callback({ forged: true }), {
    headers: { Cookie: bad.cookie },
    redirect: "manual",
  });
  expect(forged.headers.get("Location")).toBe(
    `${wallet}?provider=google&status=failed&error=provider_error`,
  );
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
        subjects: { work: WORK_SUB },
      }),
    });
    expect(response.status).toBe(400);
  }
});

test("cancelled consent marks the enrollment failed and redirects cleanly", async () => {
  const flow = await start({ returnUrl: mobileReturn, omitOrigin: true });
  const callback = flow.callback();
  callback.searchParams.set("error", "access_denied");
  const response = await fetch(callback, {
    headers: { Cookie: flow.cookie },
    redirect: "manual",
  });
  expect(response.headers.get("Location")).toBe(
    `${mobileReturn}?provider=google&status=cancelled`,
  );
  const status = (await (await flow.request()).json()) as { status: string; error: string };
  expect(status.status).toBe("failed");
  expect(status.error).toBe("oauth_cancelled");
});
