/**
 * End to end: the client SDK signs in with a synthetic Google key, proves the token locally with
 * ProveKit, proves World ID ownership with a real WIP-103 proof, and the real issuer binary
 * signs a credential. Every proof here is real; only Google's key and the registry are synthetic.
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import type { JWK } from "jose";
import {
  EmailCredentialClient,
  EmailIssuer,
  IssuerApiError,
  oidcNonce,
  slotCommitment,
  type SignIn,
} from "../sdk/client";
import { PATHS, ProveKitCliProver, SyntheticGoogle, TestAuthenticator } from "../sdk/local";
import { wasmRuntime } from "../sdk/runtime";
import type { Category } from "../sdk/types";
import { testIssuer } from "../demo/local-issuer";

const CLIENT_ID = "synthetic-client.apps.googleusercontent.com";
const WORK = 65001;
const SCHOOL = 65002;
const runtime = await wasmRuntime(await Bun.file(PATHS.wasm).arrayBuffer());
const google = await SyntheticGoogle.create({ email: "x@x.example", sub: "x" });
let trustedKeys: JWK[] | null = [google.jwk];
const validRoots = new Set<string>();
const prover = new ProveKitCliProver();
let issuer: Awaited<ReturnType<typeof testIssuer>>;

/** Every request body the client sent to the issuer. */
const sent: string[] = [];
const realFetch = globalThis.fetch;

function account(seed: number) {
  return new TestAuthenticator({
    holderSeed: Array(32).fill(seed),
    leafIndex: seed,
    factors: {
      [WORK]: "0x" + (1000 + seed).toString(16).padStart(64, "0"),
      [SCHOOL]: "0x" + (2000 + seed).toString(16).padStart(64, "0"),
    },
  });
}

async function client(authenticator: TestAuthenticator, tokens = google, localRuntime = runtime) {
  validRoots.add(await authenticator.registryRoot());
  return new EmailCredentialClient({
    issuer: new EmailIssuer(issuer.url),
    google: tokens,
    authenticator,
    prover,
    runtime: localRuntime,
    googleKeys: async () => [tokens.jwk],
    expected: { googleClientId: CLIENT_ID },
  });
}

function as(email: string, hd?: string) {
  google.account = { email, hd: hd ?? email.split("@")[1]!.toLowerCase(), sub: `google-${email}` };
  google.overrides = {};
}

async function apiError(promise: Promise<unknown>) {
  const error = await promise.then(
    () => undefined,
    (caught) => caught,
  );
  expect(error).toBeInstanceOf(IssuerApiError);
  return (error as IssuerApiError).code;
}

beforeAll(async () => {
  issuer = await testIssuer({
    port: 4196,
    clientId: CLIENT_ID,
    // Force a fresh lookup at redemption so rotation tests need no wall-clock sleeps.
    googleKeys: () => trustedKeys === null
      ? new Response(null, { status: 503 })
      : Response.json({ keys: trustedKeys }, { headers: { "Cache-Control": "no-store" } }),
    validRoots,
  });
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input).startsWith(issuer.url) && typeof init?.body === "string") sent.push(init.body);
    return realFetch(input, init);
  }) as typeof fetch;
}, 600_000);

afterAll(async () => {
  globalThis.fetch = realFetch;
  await issuer?.close();
  const runs = prover.runs;
  if (runs.length > 0) {
    const wall = runs.map((run) => run.wallMs).sort((a, b) => a - b);
    const rss = runs.map((run) => run.maxRssKb ?? 0).sort((a, b) => a - b);
    console.log(
      `evidence prover: ${runs.length} runs, wall median ${Math.round(wall[wall.length >> 1]!)} ms ` +
        `(max ${Math.round(wall.at(-1)!)}), peak RSS median ${Math.round(rss[rss.length >> 1]! / 1024)} MiB ` +
        `(max ${Math.round(rss.at(-1)! / 1024)})`,
    );
  }
});

test("a School-only account enrolls after one sign-in that bound both slots", async () => {
  const ada = account(11);
  let nonceSecret = "";
  const app = await client(ada, google, {
    ...runtime,
    evidenceWitness: (inputs) => {
      nonceSecret = inputs.nonceSecret;
      return runtime.evidenceWitness(inputs);
    },
  });
  as("Ada.Lovelace+lab@Stanford.EXAMPLE", "stanford.example");
  const before = sent.length;

  const signIn = await app.signIn({ categories: ["work", "school"] });
  expect(signIn).not.toHaveProperty("nonceSecret");
  const stored = await app.issue(signIn, "work");

  expect(stored.category).toBe("school");
  expect(stored.issuerSchemaId).toBe(SCHOOL);
  expect(stored.email).toBe("ada.lovelace@stanford.example");
  expect(stored.organization).toBe("Stanford");
  const credential = JSON.parse(Buffer.from(stored.credential, "base64").toString());
  expect(credential.issuer_schema_id).toBe(SCHOOL);
  expect(credential.sub).toBe(await ada.subject(SCHOOL));
  expect(credential.claims.slice(3).every((claim: string) => BigInt(claim) === 0n)).toBe(true);
  expect(BigInt(credential.claims[2])).toBe(1n);

  expect(sent.length - before).toBe(2);
  const challenge = JSON.parse(sent[before]!);
  const redemption = JSON.parse(sent[before + 1]!);
  expect(Object.keys(challenge).sort()).toEqual(["evidence", "operation", "preferredCategory"]);
  expect(Object.keys(redemption).sort()).toEqual(["challengeId", "opening", "ownershipProof", "subject"]);
  expect(redemption.subject).toBe(credential.sub);
  expect(redemption.opening).toMatch(/^[0-9a-f]{64}$/);
  const { statement } = await runtime.evidenceStatement(challenge.evidence);
  expect(statement.schoolCommitment).toBe(await slotCommitment(SCHOOL, credential.sub, redemption.opening));
  expect(statement.workCommitment).not.toBe(await slotCommitment(WORK, await ada.subject(WORK), redemption.opening));
  expect(sent[before]).not.toContain(redemption.opening);
  expect(sent[before]).not.toContain(credential.sub.slice(2));
  expect(sent[before]).not.toContain(Buffer.from(credential.sub.slice(2), "hex").reverse().toString("hex"));

  const traffic = sent.slice(before).join("\n");
  const salt = BigInt(stored.emailSalt);
  const saltHex = salt.toString(16).padStart(64, "0");
  const token = google.issued.at(-1)!;
  const secrets = {
    "the nonce secret": nonceSecret,
    "the token": token,
    "the token payload": token.split(".")[1]!,
    "the token signature": token.split(".")[2]!,
    "the canonical email": "ada.lovelace@",
    "the raw email": "Ada.Lovelace+lab",
    "the Google subject": "google-Ada",
    "the salt (hex)": saltHex,
    "the salt (little-endian hex)": saltHex.match(/../g)!.reverse().join(""),
    "the salt (decimal)": salt.toString(),
    // The other prepared subject never leaves the device either.
    "the Work subject": (await ada.subject(WORK)).slice(2),
    "the Work subject (little-endian)": Buffer.from((await ada.subject(WORK)).slice(2), "hex").reverse().toString("hex"),
  };
  const leaked = Object.entries(secrets).filter(([, value]) => traffic.includes(value));
  expect(leaked.map(([label]) => label)).toEqual([]);
  expect(traffic.length).toBeGreaterThan(0);
}, 120_000);

test("a Work-only account needs a prepared Work slot", async () => {
  const app = await client(account(12));
  as("grace@acme.example");
  const signIn = await app.signIn({ categories: ["school"] });
  expect(await apiError(app.issue(signIn))).toBe("not_eligible");

  const again = await app.signIn({ categories: ["work"] });
  const stored = await app.issue(again);
  expect(stored.category).toBe("work");
  expect(stored.issuerSchemaId).toBe(WORK);
}, 120_000);

test("a dual-list account chooses one category and one sign-in yields one credential", async () => {
  const app = await client(account(13));
  as("nurse@hospital.example");
  const signIn = await app.signIn({ categories: ["work", "school"] });
  const before = sent.length;
  const proofs = prover.runs.length;
  const first = app.issue(signIn);
  await expect(app.issue(signIn, "work")).rejects.toThrow("already used");
  await expect(first).rejects.toMatchObject({ status: 422, code: "category_required" });
  const stored = await app.issue(signIn, "school");
  expect(stored.category).toBe("school");
  expect(prover.runs.length).toBe(proofs + 1);
  expect(JSON.parse(sent[before + 1]!).evidence).toEqual(JSON.parse(sent[before]!).evidence);
  await expect(app.issue(signIn, "work")).rejects.toThrow("already used");
}, 180_000);

test("unsupported organizations are rejected at challenge time, and renew cannot reroute", async () => {
  const holder = account(14);
  const app = await client(holder);
  as("eve@unknown.example");
  const signIn = await app.signIn({ categories: ["work", "school"] });
  expect(await apiError(app.issue(signIn, "work"))).toBe("not_eligible");

  as("bob@stanford.example");
  const school = await app.signIn({ categories: ["work", "school"], operation: "renew" });
  await expect(app.issue(school)).rejects.toThrow("explicit category");
  expect(await apiError(app.issue(school, "work"))).toBe("not_eligible");
  expect(holder.runs).toHaveLength(0);
  const { evidence } = JSON.parse(sent.at(-1)!);
  const api = new EmailIssuer(issuer.url);
  for (const operation of ["renew", "reissue"] as const) {
    expect(await apiError(api.challenge({ operation, evidence }))).toBe("category_required");
    expect(await apiError(api.challenge({ operation, preferredCategory: "work", evidence }))).toBe("not_eligible");
  }
}, 180_000);

test("uniqueness: one address per World ID; reissue keeps genesis and expiry with a fresh commitment", async () => {
  const owner = account(15);
  const app = await client(owner);
  as("Linus+one@Acme.example", "acme.example");
  google.overrides = { iat: Math.floor(Date.now() / 1000) - 30 };
  const first = await app.issue(await app.signIn({ categories: ["work"] }), "work");

  as("linus+two@acme.example", "acme.example");
  expect(await apiError(app.issue(await app.signIn({ categories: ["work"] }), "work"))).toBe(
    "email_already_enrolled",
  );
  const reissue = await app.signIn({ categories: ["work"], operation: "reissue" });
  await expect(app.issue(reissue)).rejects.toThrow("explicit category");
  const reissued = await app.issue(reissue, "work");
  expect(reissued.email).toBe(first.email);
  expect(reissued.emailSalt).not.toBe(first.emailSalt);
  const decode = (encoded: string) => JSON.parse(Buffer.from(encoded, "base64").toString());
  expect(decode(reissued.credential).claims[0]).not.toBe(decode(first.credential).claims[0]);
  expect(decode(reissued.credential).genesis_issued_at).toBe(decode(first.credential).genesis_issued_at);
  expect(decode(reissued.credential).expires_at).toBe(decode(first.credential).expires_at);

  const renewed = await app.issue(await app.signIn({ categories: ["work"], operation: "renew" }), "work");
  expect(renewed.operation).toBe("renew");
  expect(decode(renewed.credential).genesis_issued_at).toBe(decode(first.credential).genesis_issued_at);
  expect(Number(decode(renewed.credential).expires_at)).toBeGreaterThan(Number(decode(first.credential).expires_at));

  // Another World ID cannot take the address.
  const other = await client(account(16));
  expect(await apiError(other.issue(await other.signIn({ categories: ["work"] }), "work"))).toBe(
    "email_already_claimed",
  );
}, 300_000);

test("two World IDs racing for one address: exactly one wins", async () => {
  as("race@acme.example");
  const contenders = await Promise.all([client(account(17)), client(account(18))]);
  const signIns: SignIn[] = [];
  for (const app of contenders) signIns.push(await app.signIn({ categories: ["work"] }));
  const results = await Promise.allSettled(contenders.map((app, i) => app.issue(signIns[i]!, "work")));
  const won = results.filter((result) => result.status === "fulfilled");
  const lost = results.filter((result) => result.status === "rejected") as PromiseRejectedResult[];
  expect(won.length).toBe(1);
  expect(lost.map((result) => (result.reason as IssuerApiError).code)).toEqual(["email_already_claimed"]);
}, 240_000);

async function preparedEnrollment(holder: TestAuthenticator) {
  validRoots.add(await holder.registryRoot());
  const api = new EmailIssuer(issuer.url);
  // Build both slots by hand so we can swap their openings independently.
  const work = { subject: await holder.subject(WORK), opening: "01".repeat(32) };
  const school = { subject: await holder.subject(SCHOOL), opening: "02".repeat(32) };
  const workCommitment = await slotCommitment(WORK, work.subject, work.opening);
  const schoolCommitment = await slotCommitment(SCHOOL, school.subject, school.opening);
  const nonceSecret = "03".repeat(32);
  const nonce = await oidcNonce(workCommitment, schoolCommitment, nonceSecret);
  const witness = await runtime.evidenceWitness({
    token: await google.getIdToken({ clientId: CLIENT_ID, nonce }),
    modulus: google.jwk.n!,
    clientId: CLIENT_ID,
    workCommitment,
    schoolCommitment,
    nonceSecret,
    emailSalt: "0x" + "05".padStart(64, "0"),
  });
  const evidence = await prover.prove(witness.proverToml);
  const challenge = (preferredCategory: Category) => api.challenge({ operation: "enroll", preferredCategory, evidence });
  async function redemption(category: Category, signer = holder) {
    const { challengeId, nonce, context } = await challenge(category);
    const slot = category === "work" ? work : school;
    const subject = await signer.subject(category === "work" ? WORK : SCHOOL);
    const ownershipProof = await signer.ownershipProof({ subject, nonce, context });
    return { challengeId, ...slot, ownershipProof };
  }
  return { api, work, school, evidence, challenge, redemption };
}

test("key removal and JWKS outages at redemption consume only the challenge", async () => {
  as("rotation@acme.example");
  const { api, redemption } = await preparedEnrollment(account(24));
  const replacement = await SyntheticGoogle.create(google.account);
  for (const failure of [
    { keys: [replacement.jwk], status: 422, code: "untrusted_google_key", retryable: false },
    { keys: null, status: 503, code: "google_keys_unavailable", retryable: true },
  ]) {
    const request = await redemption("work");
    const { keys, ...expected } = failure;
    trustedKeys = keys;
    try {
      await expect(api.credential(request)).rejects.toMatchObject(expected);
    } finally {
      trustedKeys = [google.jwk];
    }
    expect(await apiError(api.credential(request))).toBe("challenge_not_found");
  }

  // Same proof, same email, fresh challenge: neither failure committed a replay tag or reservation.
  const issued = await api.credential(await redemption("work"));
  expect(issued.issuerSchemaId).toBe(WORK);
  expect(await apiError(api.credential(await redemption("work")))).toBe("evidence_already_used");
}, 180_000);

test("slot swaps, foreign ownership, unknown roots and cross-schema evidence replay fail", async () => {
  as("mallory@hospital.example");
  const victim = account(19);
  const attacker = account(20);
  validRoots.add(await victim.registryRoot());
  const { api, work, school, evidence, challenge, redemption } = await preparedEnrollment(attacker);
  const relabeled = structuredClone(evidence);
  const index = 256 + 32; // After the RSA modulus and client ID hash.
  relabeled.public_inputs.splice(index, 2, evidence.public_inputs[index + 1]!, evidence.public_inputs[index]!);
  expect(await apiError(api.challenge({ operation: "enroll", evidence: relabeled }))).toBe("invalid_evidence_proof");

  for (const bad of [school, { ...work, opening: school.opening }, { ...work, subject: school.subject }]) {
    const { challengeId } = await challenge("work");
    expect(await apiError(api.credential({ challengeId, ...bad, ownershipProof: "invalid" }))).toBe("invalid_subject_opening");
  }

  expect(await apiError(api.credential(await redemption("work", victim)))).toBe("invalid_ownership_proof");

  // A valid ownership proof against a root the registry does not accept.
  validRoots.delete(await attacker.registryRoot());
  expect(await apiError(api.credential(await redemption("work")))).toBe("invalid_merkle_root");
  validRoots.add(await attacker.registryRoot());

  // Both challenges are valid before either is redeemed. Exactly one reservation may commit.
  const requests = [await redemption("work"), await redemption("school")];
  const results = await Promise.allSettled(requests.map((request) => api.credential(request)));
  expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
  expect(results.find((result) => result.status === "rejected")?.reason.code).toBe("evidence_already_used");
  expect(await apiError(api.credential(requests[0]!))).toBe("challenge_not_found");
}, 240_000);

test("the issuer rejects keys outside the trusted JWKS and stale sign-ins", async () => {
  // A token signed by a key the issuer does not trust still proves, but the issuer refuses it.
  const rogue = await SyntheticGoogle.create({ email: "rogue@acme.example", sub: "rogue", hd: "acme.example" });
  const app = await client(account(21), rogue);
  expect(await apiError(app.issue(await app.signIn({ categories: ["work"] }), "work"))).toBe(
    "untrusted_google_key",
  );

  // A token issued more than five minutes ago is too old at the issuer.
  as("old@acme.example");
  const stale = await client(account(22));
  google.overrides = { iat: Math.floor(Date.now() / 1000) - 400 };
  const signIn = await stale.signIn({ categories: ["work"] });
  google.overrides = {};
  expect(await apiError(stale.issue(signIn, "work"))).toBe("evidence_expired");
}, 180_000);

test("the client refuses tokens it cannot verify before proving", async () => {
  const app = await client(account(23));
  as("dana@acme.example");
  google.overrides = { email_verified: false };
  await expect(app.signIn({ categories: ["work"] })).rejects.toThrow("verified Google Workspace");
  as("dana@acme.example");
  google.overrides = { aud: "another-client" };
  await expect(app.signIn({ categories: ["work"] })).rejects.toThrow();
  as("dana@acme.example");
  google.forge = true;
  await expect(app.signIn({ categories: ["work"] })).rejects.toThrow();
  google.forge = false;
  google.account = { email: "dana@acme.example", sub: "dana" };
  await expect(app.signIn({ categories: ["work"] })).rejects.toThrow("verified Google Workspace");
});
