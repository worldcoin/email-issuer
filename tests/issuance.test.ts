import { afterAll, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CompactSign, exportJWK, generateKeyPair, SignJWT, type JWTPayload } from "jose";
import { verifyIssuance } from "../demo/issuance";
import type { IssuanceRecord, LiveCredential } from "../sdk/types";

const root = resolve(import.meta.dir, "..");
const cli = join(root, "proof/.tools/bin/provekit-cli");
const directory = await mkdtemp(join(tmpdir(), "issuance-circuit-"));
const keys = await generateKeyPair("RS256");
const jwk = await exportJWK(keys.publicKey);
const now = Math.floor(Date.now() / 1000);
const subject = "0x" + "01".repeat(32);
const nonce = createHash("sha256")
  .update(
    Buffer.concat([
      Buffer.from("world-id/email-issuance/v1"),
      Buffer.alloc(32, 7),
      Buffer.from(subject.slice(2), "hex"),
    ]),
  )
  .digest("base64url");

afterAll(() => rm(directory, { recursive: true, force: true }));

async function fixture(
  claims: JWTPayload = {},
  email = "Owner+test@gmail.com",
  holder = subject,
  rawPayload?: string,
) {
  const payload = {
    iss: "https://accounts.google.com",
    aud: "issuance-test",
    sub: "google-account",
    iat: now,
    exp: now + 300,
    nonce,
    email: "Owner+test@gmail.com",
    email_verified: true,
    ...claims,
  };
  const token = rawPayload
    ? await new CompactSign(new TextEncoder().encode(rawPayload))
        .setProtectedHeader({ alg: "RS256", kid: "test" })
        .sign(keys.privateKey)
    : await new SignJWT(payload)
        .setProtectedHeader({ alg: "RS256", kid: "test" })
        .sign(keys.privateKey);

  const child = Bun.spawn(["cargo", "run", "--quiet", "--locked", "--example", "issuance-fixture"], {
    cwd: root,
    env: { ...process.env, RUSTC_WRAPPER: "", RUSTFLAGS: "" },
    stdin: new Blob([
      JSON.stringify({
        token,
        email,
        subject: holder,
        verified_at: now,
        modulus: [...Buffer.from(jwk.n!, "base64url")],
      }),
    ]),
    stdout: "pipe",
    stderr: "pipe",
  });
  const output = await new Response(child.stdout).text();
  const errors = await new Response(child.stderr).text();
  if ((await child.exited) !== 0) {
    throw new Error(`The test fixture failed: ${errors}`);
  }
  const parsed = JSON.parse(output) as {
    input: string;
    issued: LiveCredential;
    opening: string;
    commitment: string;
  };
  return { ...parsed, token, payload };
}

async function prove(input: string) {
  const witnessPath = join(directory, "Prover.toml");
  const proofPath = join(directory, "proof.json");
  await Bun.write(witnessPath, input);
  const child = Bun.spawn(
    [cli, "prove", "--prover", join(root, "artifacts/issuance.pkp"), "--input", witnessPath, "--out", proofPath],
    { stdout: "ignore", stderr: "pipe" },
  );
  const errors = await new Response(child.stderr).text();
  const status = await child.exited;
  return { status, proof: proofPath, errors };
}

const validScenarios: [string, JWTPayload][] = [
  ["Owner+test@gmail.com", {}],
  [
    "Owner+test@example.com",
    { email: "Owner+test@EXAMPLE.COM", hd: "example.com", azp: "issuance-test", nbf: now },
  ],
];

for (const [email, claims] of validScenarios) {
  test(
    `a public proof binds the token and credential for ${email.split("@")[1]}`,
    async () => {
      const data = await fixture(claims, email);
      const result = await prove(data.input);
      if (result.status !== 0) {
        throw new Error(`Proof failed: ${result.errors.slice(-5000)}`);
      }

      const record: IssuanceRecord = {
        version: 1,
        client_id: "issuance-test",
        modulus: jwk.n!,
        verified_at: now,
        commitment: data.commitment,
        issuer: data.issued.issuer,
        proof: await Bun.file(result.proof).json(),
      };
      const trusted = {
        clientId: "issuance-test",
        issuer: data.issued.issuer,
        cli,
        verifier: join(root, "artifacts/issuance.pkv"),
        keys: async () => [jwk],
      };

      expect(await verifyIssuance(record, trusted)).toEqual({
        valid: true,
        commitment: data.commitment,
      });

      const publicData = JSON.stringify(record);
      expect(publicData).not.toContain(data.token);
      expect(publicData).not.toContain(email);
      expect(publicData).not.toContain(subject);

      await expect(verifyIssuance({ ...record, commitment: "0x01" }, trusted)).rejects.toThrow(
        "public statement",
      );
      await expect(verifyIssuance(record, { ...trusted, keys: async () => [] })).rejects.toThrow(
        "untrusted Google key",
      );
    },
    180_000,
  );
}

const tamperedScenarios = [
  "email",
  "subject",
  "nonce",
  "audience",
  "expiry",
  "unverified",
  "signature",
  "nested",
  "duplicate",
] as const;

for (const scenario of tamperedScenarios) {
  test(
    `the issuance circuit rejects a changed ${scenario}`,
    async () => {
      const claimOverrides: JWTPayload =
        scenario === "nonce"
          ? { nonce: "wrong" }
          : scenario === "audience"
            ? { aud: "another-client" }
            : scenario === "expiry"
              ? { exp: now - 1 }
              : scenario === "unverified"
                ? { email_verified: false }
                : {};
      const emailOverride = scenario === "email" ? "different@gmail.com" : "Owner+test@gmail.com";
      const holderOverride = scenario === "subject" ? "0x" + "02".repeat(32) : subject;

      let data = await fixture(claimOverrides, emailOverride, holderOverride);
      if (scenario === "signature") {
        data.input = data.input.replace(
          /rsa_signature = \[(\d+)/,
          (_, first: string) => `rsa_signature = [${Number(first) ^ 1}`,
        );
      }
      if (scenario === "nested" || scenario === "duplicate") {
        const raw =
          scenario === "nested"
            ? JSON.stringify({ ...data.payload, nonce: "wrong", nested: { nonce } })
            : JSON.stringify(data.payload).replace('"nonce":', '"nonce":"wrong","nonce":');
        data = await fixture({}, "Owner+test@gmail.com", subject, raw);
      }

      const result = await prove(data.input);
      expect(result.status).not.toBe(0);
    },
    90_000,
  );
}

const invalidEvidence: Record<string, JWTPayload> = {
  issuer: { iss: "https://attacker.example" },
  future: { iat: now + 1 },
  old: { iat: now - 301 },
  presenter: { azp: "another-client" },
  not_before: { nbf: now + 1 },
  authority: { email: "Owner+test@external.example" },
  empty_sub: { sub: "" },
  empty_hd: { email: "Owner+test@example.com", hd: "" },
};

for (const [name, claims] of Object.entries(invalidEvidence)) {
  test(
    `the issuance circuit rejects invalid ${name} evidence`,
    async () => {
      const data = await fixture(claims, String(claims.email ?? "Owner+test@gmail.com"));
      expect((await prove(data.input)).status).not.toBe(0);
    },
    90_000,
  );
}

const malformedJwtEmails: [string, JWTPayload][] = [
  ["consecutive dots in domain", { email: "Owner@bad..example.com", hd: "example.com" }],
  ["leading hyphen in domain label", { email: "Owner@-example.com", hd: "example.com" }],
  ["trailing hyphen in domain label", { email: "Owner@example-.com", hd: "example.com" }],
  ["escaped backslash in email", { email: "Owner\\b@gmail.com" }],
];

for (const [label, claims] of malformedJwtEmails) {
  test(
    `the issuance circuit rejects ${label}`,
    async () => {
      const data = await fixture(claims, "Owner@example.com");
      expect((await prove(data.input)).status).not.toBe(0);
    },
    90_000,
  );
}
