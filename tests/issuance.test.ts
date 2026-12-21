import { afterAll, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CompactSign, exportJWK, generateKeyPair, SignJWT, type JWTPayload } from "jose";
import { verifyIssuance } from "../demo/issuance";
import {
  CREDENTIAL_TTL_SECONDS,
  type IssuanceRecord,
  type PublicKeyCoords,
} from "../sdk/types";

const root = resolve(import.meta.dir, "..");
const cli = join(root, "proof/.tools/bin/provekit-cli");
const directory = await mkdtemp(join(tmpdir(), "issuance-circuit-"));
const keys = await generateKeyPair("RS256");
const jwk = await exportJWK(keys.publicKey);
const now = Math.floor(Date.now() / 1000);
const workSubject = "0x" + "01".repeat(32);
const schoolSubject = "0x" + "02".repeat(32);
const zeroBytes = Buffer.alloc(32, 0);

function computeNonceV2(work?: string, school?: string): string {
  return createHash("sha256")
    .update(
      Buffer.concat([
        Buffer.from("world-id/email-issue/v2"),
        Buffer.alloc(32, 7),
        work ? Buffer.from(work.slice(2), "hex") : zeroBytes,
        school ? Buffer.from(school.slice(2), "hex") : zeroBytes,
      ]),
    )
    .digest("base64url");
}

const defaultNonce = computeNonceV2(workSubject, undefined);

afterAll(() => rm(directory, { recursive: true, force: true }));

async function fixture(
  claims: JWTPayload = {},
  canonicalEmail = "owner.demo@acme.example",
  options: {
    subject?: string;
    workSubject?: string;
    schoolSubject?: string;
    issuerSchemaId?: number;
    claimOverrides?: [number, number][];
    genesisIssuedAt?: number;
    expiresAt?: number;
    rawPayload?: string;
  } = {},
) {
  const holder = options.subject ?? workSubject;
  const nonce = computeNonceV2(
    options.workSubject ?? (options.schoolSubject ? undefined : workSubject),
    options.schoolSubject,
  );
  const payload: JWTPayload = {
    iss: "https://accounts.google.com",
    aud: "issuance-test",
    sub: "google-account",
    iat: now,
    exp: now + 300,
    nonce,
    email: "Owner.Demo+work+2@ACME.EXAMPLE",
    email_verified: true,
    hd: "acme.example",
    ...claims,
  };
  if (payload.hd === undefined) {
    delete payload.hd;
  }
  const token = options.rawPayload
    ? await new CompactSign(new TextEncoder().encode(options.rawPayload))
        .setProtectedHeader({ alg: "RS256", kid: "test" })
        .sign(keys.privateKey)
    : await new SignJWT(payload)
        .setProtectedHeader({ alg: "RS256", kid: "test" })
        .sign(keys.privateKey);

  const child = Bun.spawn(
    ["cargo", "run", "--offline", "--quiet", "--locked", "--example", "issuance-fixture"],
    {
      cwd: root,
      env: { ...process.env, RUSTC_WRAPPER: "", RUSTFLAGS: "" },
      stdin: new Blob([
        JSON.stringify({
          token,
          email: canonicalEmail,
          subject: holder,
          work_subject: options.workSubject,
          school_subject: options.schoolSubject,
          issuer_schema_id: options.issuerSchemaId ?? 65001,
          claim_overrides: options.claimOverrides,
          genesis_issued_at: options.genesisIssuedAt,
          expires_at: options.expiresAt,
          verified_at: now,
          modulus: [...Buffer.from(jwk.n!, "base64url")],
        }),
      ]),
      stdout: "pipe",
      stderr: "pipe",
    },
  );
  const output = await new Response(child.stdout).text();
  const errors = await new Response(child.stderr).text();
  if ((await child.exited) !== 0) {
    throw new Error(`The test fixture failed: ${errors}`);
  }
  const parsed = JSON.parse(output) as {
    input: string;
    issued: { issuer: PublicKeyCoords; issuer_schema_id: number };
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

const validScenarios: [
  string,
  string,
  JWTPayload,
  Parameters<typeof fixture>[2],
][] = [
  [
    "work enrollment with Policy v1 canonicalization",
    "owner.demo@acme.example",
    { email: "Owner.Demo+work+2@ACME.EXAMPLE", hd: "acme.example", azp: "issuance-test", nbf: now },
    { issuerSchemaId: 65001 },
  ],
  [
    "dual-subject school auto-route reissue preserving earlier genesis and shorter expiry",
    "student@stanford.example",
    { email: "Student@stanford.example", hd: "stanford.example" },
    {
      subject: schoolSubject,
      workSubject,
      schoolSubject,
      issuerSchemaId: 65002,
      genesisIssuedAt: now - 86_400 * 30,
      expiresAt: now + CREDENTIAL_TTL_SECONDS - 86_400 * 30,
    },
  ],
];

for (const [label, canonicalEmail, claims, opts] of validScenarios) {
  test(
    `a public proof binds the token and credential (${label})`,
    async () => {
      const data = await fixture(claims, canonicalEmail, opts);
      const result = await prove(data.input);
      if (result.status !== 0) {
        throw new Error(`Proof failed: ${result.errors.slice(-5000)}`);
      }

      const schemaId = opts?.issuerSchemaId ?? 65001;
      const record: IssuanceRecord = {
        version: 2,
        clientId: "issuance-test",
        modulus: jwk.n!,
        verifiedAt: now,
        issuerSchemaId: schemaId,
        commitment: data.commitment,
        issuer: data.issued.issuer,
        proof: await Bun.file(result.proof).json(),
      };
      const trusted = {
        clientId: "issuance-test",
        issuer: data.issued.issuer,
        allowedSchemaIds: [65001, 65002],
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
      expect(publicData).not.toContain(canonicalEmail);
      expect(publicData).not.toContain(workSubject);
      expect(publicData).not.toContain(schoolSubject);

      await expect(verifyIssuance({ ...record, commitment: "0x01" }, trusted)).rejects.toThrow(
        "public statement",
      );
      await expect(
        verifyIssuance({ ...record, issuerSchemaId: schemaId === 65001 ? 65002 : 65001 }, trusted),
      ).rejects.toThrow("public statement");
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
      const emailOverride =
        scenario === "email" ? "different@acme.example" : "owner.demo@acme.example";
      const holderOverride = scenario === "subject" ? schoolSubject : workSubject;

      let data = await fixture(claimOverrides, emailOverride, {
        subject: holderOverride,
        workSubject,
      });
      if (scenario === "signature") {
        data.input = data.input.replace(
          /rsa_signature = \[(\d+)/,
          (_, first: string) => `rsa_signature = [${Number(first) ^ 1}`,
        );
      }
      if (scenario === "nested" || scenario === "duplicate") {
        const raw =
          scenario === "nested"
            ? JSON.stringify({ ...data.payload, nonce: "wrong", nested: { nonce: defaultNonce } })
            : JSON.stringify(data.payload).replace('"nonce":', '"nonce":"wrong","nonce":');
        data = await fixture({}, "owner.demo@acme.example", { rawPayload: raw });
      }

      const result = await prove(data.input);
      expect(result.status).not.toBe(0);
    },
    90_000,
  );
}

// Validly signed credentials whose claims leave the layout: email, verified_at, policy, then zeros.
const offPolicyClaims: Record<string, [number, number][]> = {
  "the legacy category bitmask layout": [
    [5, 2],
    [6, 1],
  ],
  "an extra non-zero claim": [[14, 1]],
  "a wrong policy": [[5, 2]],
};

for (const [label, claimOverrides] of Object.entries(offPolicyClaims)) {
  test(
    `the issuance circuit rejects a credential with ${label}`,
    async () => {
      const data = await fixture({}, "owner.demo@acme.example", { claimOverrides });
      expect((await prove(data.input)).status).not.toBe(0);
    },
    90_000,
  );
}

const invalidEvidence: Record<string, [JWTPayload, string]> = {
  issuer: [{ iss: "https://attacker.example" }, "owner.demo@acme.example"],
  future: [{ iat: now + 1 }, "owner.demo@acme.example"],
  old: [{ iat: now - 301 }, "owner.demo@acme.example"],
  presenter: [{ azp: "another-client" }, "owner.demo@acme.example"],
  not_before: [{ nbf: now + 1 }, "owner.demo@acme.example"],
  missing_hd: [{ email: "owner@acme.example", hd: undefined }, "owner@acme.example"],
  consumer_gmail: [{ email: "owner@gmail.com", hd: "gmail.com" }, "owner@gmail.com"],
  consumer_googlemail: [
    { email: "owner@googlemail.com", hd: "googlemail.com" },
    "owner@googlemail.com",
  ],
  empty_sub: [{ sub: "" }, "owner.demo@acme.example"],
  empty_hd: [{ email: "owner@acme.example", hd: "" }, "owner@acme.example"],
};

for (const [name, [claims, canonical]] of Object.entries(invalidEvidence)) {
  test(
    `the issuance circuit rejects invalid ${name} evidence`,
    async () => {
      const data = await fixture(claims, canonical);
      expect((await prove(data.input)).status).not.toBe(0);
    },
    90_000,
  );
}

const malformedJwtEmails: [string, JWTPayload][] = [
  ["consecutive dots in domain", { email: "owner@bad..acme.example", hd: "acme.example" }],
  ["leading hyphen in domain label", { email: "owner@-acme.example", hd: "acme.example" }],
  ["trailing hyphen in domain label", { email: "owner@acme-.example", hd: "acme.example" }],
  ["escaped backslash in email", { email: "owner\\b@acme.example", hd: "acme.example" }],
  ["empty local part before plus", { email: "+tag@acme.example", hd: "acme.example" }],
];

for (const [label, claims] of malformedJwtEmails) {
  test(
    `the issuance circuit rejects ${label}`,
    async () => {
      const data = await fixture(claims, "owner@acme.example");
      expect((await prove(data.input)).status).not.toBe(0);
    },
    90_000,
  );
}
