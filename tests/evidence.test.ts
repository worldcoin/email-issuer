/**
 * The `proof/evidence` circuit: an honest witness proves and verifies, and each tampered witness
 * fails to prove. Tampering edits the witness after the runtime builds it, so these cases test
 * the circuit constraints, not the runtime's pre-checks.
 */
import { afterAll, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { JWTPayload } from "jose";
import { oidcNonce, randomField } from "../sdk/client";
import { PATHS, ProveKitCliProver, SyntheticGoogle } from "../sdk/local";
import { wasmRuntime } from "../sdk/runtime";

const runtime = await wasmRuntime(await Bun.file(PATHS.wasm).arrayBuffer());
const google = await SyntheticGoogle.create({ email: "x", sub: "x" });
const directory = await mkdtemp(join(tmpdir(), "evidence-circuit-"));
afterAll(() => rm(directory, { recursive: true, force: true }));

const CLIENT = "evidence-test-client";
const WORK = "0x" + "0a".repeat(31).padStart(64, "0");
const SCHOOL = "0x" + "0b".repeat(31).padStart(64, "0");
const ZERO = "0x" + "0".repeat(64);
const SECRET = "11".repeat(32);
const now = Math.floor(Date.now() / 1000);

async function token(claims: JWTPayload = {}, raw?: string) {
  const nonce = await oidcNonce(WORK, SCHOOL, SECRET);
  const payload: JWTPayload = {
    iss: "https://accounts.google.com",
    aud: CLIENT,
    sub: "google-user",
    iat: now,
    exp: now + 3600,
    nonce,
    email: "Ada.L+lab@Stanford.example",
    email_verified: true,
    hd: "stanford.example",
    ...claims,
  };
  if (raw) return google.signRaw(raw.replace("NONCE", nonce));
  if (payload.hd === undefined) delete payload.hd;
  return google.sign(payload);
}

function nonceDigest(work: string, school: string) {
  return createHash("sha256")
    .update("world-id/email-nonce/v1")
    .update(Buffer.from(work.slice(2) + school.slice(2) + SECRET, "hex"))
    .digest();
}

async function witness(workCommitment = WORK, schoolCommitment = SCHOOL) {
  const claims = workCommitment === ZERO || schoolCommitment === ZERO
    ? { nonce: nonceDigest(workCommitment, schoolCommitment).toString("base64url") }
    : {};
  return runtime.evidenceWitness({
    token: await token(claims),
    modulus: google.jwk.n!,
    clientId: CLIENT,
    workCommitment,
    schoolCommitment,
    nonceSecret: SECRET,
    emailSalt: randomField(),
  });
}

/** Replaces the token in a witness with another token signed by the same key. */
function withToken(toml: string, jwt: string) {
  const [header, payload, signature] = jwt.split(".").map((part) => Buffer.from(part!, "base64url"));
  const bounded = (bytes: Buffer, max: number) =>
    `storage = [${[...bytes, ...Array(max - bytes.length).fill(0)].join(", ")}]\nlen = ${bytes.length}`;
  return toml
    .replace(/\[header\]\nstorage = \[[^\]]*\]\nlen = \d+/, `[header]\n${bounded(header!, 256)}`)
    .replace(/\[payload\]\nstorage = \[[^\]]*\]\nlen = \d+/, `[payload]\n${bounded(payload!, 1024)}`)
    .replace(/rsa_signature = \[[^\]]*\]/, `rsa_signature = [${[...signature!].join(", ")}]`);
}

function set(toml: string, key: string, value: string) {
  const pattern = new RegExp(`^${key} = .*$`, "m");
  expect(pattern.test(toml)).toBe(true);
  return toml.replace(pattern, `${key} = ${value}`);
}

/** Proves `toml`; returns `"proved"`, `"constraint"` for a failed circuit assertion, or the error. */
async function proves(toml: string) {
  const input = join(directory, `${crypto.randomUUID()}.toml`);
  const output = `${input}.json`;
  await Bun.write(input, toml);
  const child = Bun.spawn([PATHS.cli, "prove", "--prover", PATHS.evidencePkp, "--input", input, "--out", output], {
    stdout: "ignore",
    stderr: "pipe",
  });
  const stderr = await new Response(child.stderr).text();
  if ((await child.exited) === 0) return "proved";
  // Input errors (a malformed witness) would not test the circuit.
  return /Failed assertion|Cannot satisfy constraint/.test(stderr) ? "constraint" : stderr.slice(-500);
}

test("an honest witness proves the expected statement and verifies", async () => {
  const built = await witness();
  expect(built.email).toBe("ada.l@stanford.example");
  expect(built.statement.domain).toBe("stanford.example");
  expect(built.statement.workCommitment).toBe(WORK);
  expect(built.statement.schoolCommitment).toBe(SCHOOL);
  const proof = await new ProveKitCliProver().prove(built.proverToml);
  const { statement } = await runtime.evidenceStatement(proof);
  expect(statement).toEqual(built.statement);
  const file = join(directory, "honest.json");
  await Bun.write(file, JSON.stringify(proof));
  const verify = Bun.spawn([PATHS.cli, "verify", "--verifier", PATHS.evidencePkp.replace(".pkp", ".pkv"), "--proof", file], {
    stdout: "ignore",
    stderr: "ignore",
  });
  expect(await verify.exited).toBe(0);
}, 60_000);

test("either commitment may be absent, but not both", async () => {
  await expect(witness(ZERO, ZERO)).rejects.toThrow("At least one slot commitment must be nonzero");
  const workOnly = await witness(WORK, ZERO);
  const schoolOnly = await witness(ZERO, SCHOOL);
  expect(await proves(workOnly.proverToml)).toBe("proved");
  expect(await proves(schoolOnly.proverToml)).toBe("proved");

  // Match both the signed nonce and the replay tag so only the nonempty-slot assertion fails.
  const digest = nonceDigest(ZERO, ZERO);
  const jwt = await token({ nonce: digest.toString("base64url") });
  let empty = withToken(workOnly.proverToml, jwt);
  empty = set(empty, "work_commitment", JSON.stringify(ZERO));
  empty = set(empty, "replay_tag", JSON.stringify("0x00" + digest.subarray(0, 31).toString("hex")));
  expect(await proves(empty)).toBe("constraint");
}, 120_000);

test("the email digest is the same for every salt, the commitment is not", async () => {
  const [a, b] = [await witness(), await witness()];
  expect(a.statement.digest).toBe(b.statement.digest);
  expect(a.statement.commitment).not.toBe(b.statement.commitment);
  expect(a.statement.replayTag).toBe(b.statement.replayTag);
});

const tokenCases: Record<string, () => Promise<string>> = {
  "another nonce": () => token({ nonce: "A".repeat(43) }),
  "another audience": () => token({ aud: "someone-else" }),
  "an unverified email": () => token({ email_verified: false }),
  "another issuer": () => token({ iss: "https://evil.example" }),
  "a missing hd": () => token({ hd: undefined }),
  "a consumer Gmail address": () => token({ email: "ada@gmail.com", hd: "gmail.com" }),
  "a nested nonce": () =>
    token({}, JSON.stringify({ iss: "https://accounts.google.com", aud: CLIENT, sub: "s", iat: now, exp: now + 9, nonce: "x", nested: { nonce: "NONCE" }, email: "ada.l@stanford.example", email_verified: true, hd: "stanford.example" })),
  "a duplicate nonce key": () =>
    token({}, `{"iss":"https://accounts.google.com","aud":"${CLIENT}","sub":"s","iat":${now},"exp":${now + 9},"nonce":"x","nonce":"NONCE","email":"ada.l@stanford.example","email_verified":true,"hd":"stanford.example"}`),
};

for (const [label, make] of Object.entries(tokenCases)) {
  test(`the circuit rejects ${label}`, async () => {
    const built = await witness();
    expect(await proves(withToken(built.proverToml, await make()))).toBe("constraint");
  }, 60_000);
}

test("the circuit rejects a changed signature, email, slot commitment, salt, digest, domain, hd, and times", async () => {
  const built = await witness();
  const t = built.proverToml;
  const flipSignature = t.replace(/rsa_signature = \[(\d+)/, (_, first: string) => `rsa_signature = [${Number(first) ^ 1}`);
  const otherDomain = [...Buffer.from("stanford.exampla"), ...Array(63 - 16).fill(0)].join(", ");
  const cases: [string, string][] = [
    ["signature", flipSignature],
    ["work commitment", set(t, "work_commitment", JSON.stringify(ZERO))],
    ["school commitment", set(t, "school_commitment", JSON.stringify(ZERO))],
    ["swapped slots", set(set(t, "work_commitment", JSON.stringify(SCHOOL)), "school_commitment", JSON.stringify(WORK))],
    ["nonce secret", set(t, "nonce_secret", `[${Array(32).fill(18).join(", ")}]`)],
    ["commitment salt", set(t, "email_salt", JSON.stringify(randomField()))],
    ["zero salt", set(t, "email_salt", JSON.stringify("0x" + "0".repeat(64)))],
    ["digest", set(t, "digest", JSON.stringify(randomField()))],
    ["replay tag", set(t, "replay_tag", JSON.stringify(randomField()))],
    ["domain", set(t, "domain", `[${otherDomain}]`)],
    ["hd", set(t, "hd", `[${otherDomain}]`)],
    ["verified_at", set(t, "verified_at", `"${now - 1}"`)],
    ["expires_at", set(t, "expires_at", `"${now + 7200}"`)],
    ["audience hash", set(t, "client_id_hash", `[${Array(32).fill(1).join(", ")}]`)],
  ];
  const results = await Promise.all(cases.map(async ([label, toml]) => [label, await proves(toml)] as const));
  expect(results.filter(([, outcome]) => outcome !== "constraint")).toEqual([]);
  expect(await proves(t)).toBe("proved");
}, 180_000);
