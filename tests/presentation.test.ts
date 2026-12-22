import { afterAll, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { checkPublicInputs } from "../demo/policy";
import { verifyProof } from "../demo/verification";
import init, { testInputs } from "../sdk/runtime/email_poc_runtime";
import {
  circuitRequest,
  encodeCredentialBase64,
  hexField,
  type Fixture,
  type LiveProofInputs,
  type ProofRequest,
} from "../sdk/types";

const root = resolve(import.meta.dir, "..");
const cli = join(root, "proof/.tools/bin/provekit-cli");
const fixture = (await Bun.file(join(root, "artifacts/fixture.json")).json()) as Fixture;
const wasmBytes = await Bun.file(join(root, "sdk/runtime/email_poc_runtime_bg.wasm")).arrayBuffer();
await init({ module_or_path: wasmBytes });

const directory = await mkdtemp(join(tmpdir(), "presentation-circuit-"));
afterAll(() => rm(directory, { recursive: true, force: true }));

const validNow = String(Number(fixture.credential.genesis_issued_at) + 60);
const expiredNow = String(Number(fixture.credential.expires_at) + 1);

const liveFixture: LiveProofInputs = {
  category: "work",
  issuerSchemaId: fixture.issuerSchemaId,
  environment: "staging",
  provider: "google",
  operation: "enroll",
  binding: "world-id",
  email: fixture.email,
  domain: fixture.domain,
  hd: fixture.domain,
  verifiedAt: Number(fixture.credential.genesis_issued_at),
  policyVersion: 1,
  credential: encodeCredentialBase64(new TextEncoder().encode(JSON.stringify(fixture.credential))),
  emailSalt: fixture.emailSalt,
  issuer: fixture.issuer,
  factor: fixture.factor,
  holder_commitment: String(fixture.credential.sub),
  holder_blinder: BigInt(fixture.factor).toString(),
  leaf_index: String(fixture.account.leaf_index),
};

function encodeTomlValue(value: unknown): string {
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(encodeTomlValue).join(", ")}]`;
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).map(
      ([k, v]) => `${k} = ${encodeTomlValue(v)}`,
    );
    return `{ ${entries.join(", ")} }`;
  }
  throw new Error(`Unsupported TOML witness value: ${String(value)}`);
}

function toProverToml(witness: Record<string, unknown>): string {
  const lines: string[] = [];
  const tables: [string, Record<string, unknown>][] = [];
  for (const [key, value] of Object.entries(witness)) {
    if (value && typeof value === "object" && !Array.isArray(value)) {
      tables.push([key, value as Record<string, unknown>]);
    } else {
      lines.push(`${key} = ${encodeTomlValue(value)}`);
    }
  }
  for (const [name, table] of tables) {
    lines.push("", `[${name}]`);
    for (const [key, value] of Object.entries(table)) {
      lines.push(`${key} = ${encodeTomlValue(value)}`);
    }
  }
  return lines.join("\n") + "\n";
}

async function proveCircuit(circuit: "email" | "live-email", witness: Record<string, unknown>) {
  const tag = `${circuit}-${crypto.randomUUID()}`;
  const witnessPath = join(directory, `${tag}.toml`);
  const proofPath = join(directory, `${tag}.proof.json`);
  await Bun.write(witnessPath, toProverToml(witness));
  const child = Bun.spawn(
    [
      cli,
      "prove",
      "--prover",
      join(root, `artifacts/${circuit}.pkp`),
      "--input",
      witnessPath,
      "--out",
      proofPath,
    ],
    { stdout: "ignore", stderr: "pipe" },
  );
  const errors = await new Response(child.stderr).text();
  const status = await child.exited;
  return { status, proofPath, errors };
}

function buildWitness(
  data: Fixture | LiveProofInputs,
  request: ProofRequest,
): Record<string, unknown> {
  const circuitReq = circuitRequest(request, data.email);
  return JSON.parse(testInputs(JSON.stringify(circuitReq), JSON.stringify(data))) as Record<
    string,
    unknown
  >;
}

for (const discloseEmail of [false, true]) {
  const mode = discloseEmail ? "full email" : "domain only";

  test(
    `fixture presentation circuit proves and verifies (${mode})`,
    async () => {
      const request: ProofRequest = {
        nonce: "123456789",
        audience: "987654321",
        now: validNow,
        domain: fixture.domain,
        discloseEmail,
      };
      const result = await proveCircuit("email", buildWitness(fixture, request));
      if (result.status !== 0) {
        throw new Error(`Fixture proof failed: ${result.errors.slice(-2000)}`);
      }
      const proof = await Bun.file(result.proofPath).json();
      await verifyProof(cli, join(root, "artifacts/email.pkv"), proof);
      const verified = checkPublicInputs(proof, request, {
        issuer: fixture.issuer,
        issuerSchemaId: fixture.issuerSchemaId,
        holder: fixture.account_root,
      });
      expect(verified).toEqual(
        discloseEmail
          ? { valid: true, domain: fixture.domain, email: fixture.email }
          : { valid: true, domain: fixture.domain },
      );
    },
    60_000,
  );

  test(
    `live presentation circuit proves and verifies (${mode})`,
    async () => {
      const request: ProofRequest = {
        nonce: "123456789",
        audience: "987654321",
        now: validNow,
        domain: liveFixture.domain,
        discloseEmail,
      };
      const result = await proveCircuit("live-email", buildWitness(liveFixture, request));
      if (result.status !== 0) {
        throw new Error(`Live proof failed: ${result.errors.slice(-2000)}`);
      }
      const proof = await Bun.file(result.proofPath).json();
      await verifyProof(cli, join(root, "artifacts/live-email.pkv"), proof);
      const verified = checkPublicInputs(proof, request, {
        issuer: liveFixture.issuer,
        issuerSchemaId: liveFixture.issuerSchemaId,
        holder: liveFixture.holder_commitment,
      });
      expect(verified).toEqual(
        discloseEmail
          ? { valid: true, domain: liveFixture.domain, email: liveFixture.email }
          : { valid: true, domain: liveFixture.domain },
      );
    },
    60_000,
  );
}

test(
  "presentation circuits reject zero nonce, zero audience, invalid disclosure, and zero leaf index",
  async () => {
    const baseRequest: ProofRequest = {
      nonce: "123456789",
      audience: "987654321",
      now: validNow,
      domain: fixture.domain,
      discloseEmail: false,
    };

    const zeroNonce = buildWitness(fixture, { ...baseRequest, nonce: "0" });
    expect((await proveCircuit("email", zeroNonce)).status).not.toBe(0);

    const zeroAudience = buildWitness(fixture, { ...baseRequest, audience: "0" });
    expect((await proveCircuit("email", zeroAudience)).status).not.toBe(0);

    const leakedEmail = buildWitness(fixture, baseRequest);
    (leakedEmail.request as Record<string, unknown>).disclosed_email_len = fixture.email.length;
    expect((await proveCircuit("email", leakedEmail)).status).not.toBe(0);

    const expired = buildWitness(fixture, {
      ...baseRequest,
      now: expiredNow,
    });
    expect((await proveCircuit("email", expired)).status).not.toBe(0);

    const zeroLeaf = buildWitness(liveFixture, baseRequest);
    zeroLeaf.leaf_index = "0";
    expect((await proveCircuit("live-email", zeroLeaf)).status).not.toBe(0);

    const wrongHolder = buildWitness(liveFixture, baseRequest);
    wrongHolder.holder_commitment = "0x" + "01".repeat(32);
    expect((await proveCircuit("live-email", wrongHolder)).status).not.toBe(0);

    const wrongSchema = buildWitness(liveFixture, baseRequest);
    wrongSchema.issuer_schema_id = "65002";
    expect((await proveCircuit("live-email", wrongSchema)).status).not.toBe(0);
  },
  60_000,
);

test(
  "presentation circuits reject a wrong email salt or a different email",
  async () => {
    const request: ProofRequest = {
      nonce: "123456789",
      audience: "987654321",
      now: validNow,
      domain: fixture.domain,
      discloseEmail: false,
    };
    const wrongSalt = hexField((BigInt(fixture.emailSalt) + 1n).toString());
    // Same length and domain as the committed email, so only the commitment check can fail.
    const otherEmail = fixture.email.replace(/^alice/, "alicf");
    expect(otherEmail).not.toBe(fixture.email);
    for (const [circuit, data] of [
      ["email", fixture],
      ["live-email", liveFixture],
    ] as const) {
      expect(
        (await proveCircuit(circuit, buildWitness({ ...data, emailSalt: wrongSalt }, request)))
          .status,
      ).not.toBe(0);
      expect(
        (await proveCircuit(circuit, buildWitness({ ...data, email: otherEmail }, request))).status,
      ).not.toBe(0);
    }
  },
  60_000,
);

test(
  "presentation circuits enforce the verifier's genesis_issued_at_min",
  async () => {
    const genesis = BigInt(fixture.credential.genesis_issued_at as string | number);
    const baseRequest: ProofRequest = {
      nonce: "123456789",
      audience: "987654321",
      now: validNow,
      domain: fixture.domain,
      discloseEmail: false,
    };
    const atGenesis = { ...baseRequest, genesisIssuedAtMin: genesis.toString() };
    const afterGenesis = { ...baseRequest, genesisIssuedAtMin: (genesis + 1n).toString() };

    // A credential enrolled before the required minimum cannot produce a proof.
    for (const [circuit, data] of [
      ["email", fixture],
      ["live-email", liveFixture],
    ] as const) {
      expect((await proveCircuit(circuit, buildWitness(data, afterGenesis))).status).not.toBe(0);
    }

    // The bound is public: a proof for one minimum does not satisfy a request for another.
    const result = await proveCircuit("email", buildWitness(fixture, atGenesis));
    if (result.status !== 0) {
      throw new Error(`Fixture proof failed: ${result.errors.slice(-2000)}`);
    }
    const proof = await Bun.file(result.proofPath).json();
    await verifyProof(cli, join(root, "artifacts/email.pkv"), proof);
    const trusted = {
      issuer: fixture.issuer,
      issuerSchemaId: fixture.issuerSchemaId,
      holder: fixture.account_root,
    };
    expect(checkPublicInputs(proof, atGenesis, trusted)).toEqual({
      valid: true,
      domain: fixture.domain,
    });
    expect(() => checkPublicInputs(proof, afterGenesis, trusted)).toThrow();
    expect(() => checkPublicInputs(proof, baseRequest, trusted)).toThrow();
  },
  60_000,
);
