/**
 * Local (Node/Bun) implementations of the client interfaces.
 *
 * - `ProveKitCliProver` proves `proof/evidence` on this machine with `provekit-cli`.
 * - `TestAuthenticator` is a synthetic World ID: one key in an otherwise empty registry tree.
 *   It produces real WIP-103 ownership proofs for that synthetic account.
 * - `SyntheticGoogle` signs Google-shaped ID tokens with a local RSA key and serves its JWKS.
 *
 * The test authenticator and synthetic Google are for local runs and tests only.
 */
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { CompactSign, exportJWK, generateKeyPair, SignJWT, type JWK, type JWTPayload } from "jose";
import type { EvidenceProver, GoogleTokenSource, WorldIdAuthenticator } from "./client";
import type { EvidenceProof } from "./types";

const PROJECT = resolve(import.meta.dir, "..");
export const PATHS = {
  cli: join(PROJECT, "proof/.tools/bin/provekit-cli"),
  runtime: join(PROJECT, "proof/runtime/target/release/email-poc-runtime"),
  evidencePkp: join(PROJECT, "artifacts/evidence.pkp"),
  ownershipPkp: join(PROJECT, "proof/.tools/ownership.pkp"),
  wasm: join(PROJECT, "sdk/runtime/email_poc_runtime_bg.wasm"),
};

export interface ProofRun {
  wallMs: number;
  /** Peak resident set size of the prover process, from GNU time when available. */
  maxRssKb?: number;
}

/** Tool diagnostics may contain private witness data. Keep them out of errors. */
function run(command: string, args: string[], stdin?: string): Promise<{ stdout: string; stderr: string }> {
  return new Promise((done, fail) => {
    const child = spawn(command, args, { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.on("error", fail);
    child.on("close", (code) =>
      code === 0 ? done({ stdout, stderr }) : fail(new Error(`${command} failed (exit ${code}).`)),
    );
    child.stdin.end(stdin ?? "");
  });
}

async function prove(cli: string, pkp: string, toml: string, measure: boolean) {
  const directory = await mkdtemp(join(tmpdir(), "email-prover-"));
  const input = join(directory, "Prover.toml");
  const output = join(directory, "proof.json");
  try {
    await writeFile(input, toml, { mode: 0o600 });
    const args = ["prove", "--prover", pkp, "--input", input, "--out", output];
    const timeBinary = "/usr/bin/time";
    const useTime = measure && process.platform === "linux" && (await Bun.file(timeBinary).exists());
    const started = performance.now();
    const { stderr } = useTime
      ? await run(timeBinary, ["-f", "MAXRSS_KB=%M", cli, ...args])
      : await run(cli, args);
    const wallMs = performance.now() - started;
    // Delete the witness (token, salt) before anything else.
    await rm(input, { force: true });
    const rss = /MAXRSS_KB=(\d+)/.exec(stderr);
    return {
      proof: JSON.parse(await readFile(output, "utf8")) as EvidenceProof,
      run: { wallMs, maxRssKb: rss ? Number(rss[1]) : undefined },
    };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

/** Proves `proof/evidence` locally with the native ProveKit CLI. */
export class ProveKitCliProver implements EvidenceProver {
  readonly runs: ProofRun[] = [];

  constructor(
    private readonly cli = PATHS.cli,
    private readonly pkp = PATHS.evidencePkp,
  ) {}

  async prove(proverToml: string): Promise<EvidenceProof> {
    const { proof, run } = await prove(this.cli, this.pkp, proverToml, true);
    this.runs.push(run);
    return proof;
  }
}

async function runtime<T>(command: string, input: unknown): Promise<T> {
  const { stdout } = await run(PATHS.runtime, [command], JSON.stringify(input));
  return JSON.parse(stdout) as T;
}

/**
 * A synthetic World ID for local runs: one authenticator key at `leafIndex` in an otherwise
 * empty registry tree, and one credential blinding factor per schema. Its ownership proofs are
 * real WIP-103-001 ProveKit proofs; only the registry root is synthetic.
 */
export class TestAuthenticator implements WorldIdAuthenticator {
  readonly runs: ProofRun[] = [];
  root?: string;

  constructor(
    readonly account: { holderSeed: number[]; leafIndex: number; factors: Record<number, string> },
  ) {}

  async subject(issuerSchemaId: number): Promise<string> {
    const factor = this.factor(issuerSchemaId);
    const { subject } = await runtime<{ subject: string }>("test-subject", {
      leafIndex: this.account.leafIndex,
      factor,
    });
    return subject;
  }

  async ownershipProof(input: { subject: string; nonce: string; context: string }): Promise<string> {
    const factor = await this.factorForSubject(input.subject);
    const witness = await runtime<{ proverToml: string; root: string; subject: string }>(
      "ownership-witness",
      {
        account: { holderSeed: this.account.holderSeed, leafIndex: this.account.leafIndex, factor },
        nonce: hex32(input.nonce),
        context: hex32(input.context),
      },
    );
    if (witness.subject !== input.subject) throw new Error("The subject belongs to another account.");
    this.root = witness.root;
    const { proof, run } = await prove(PATHS.cli, PATHS.ownershipPkp, witness.proverToml, true);
    this.runs.push(run);
    const encoded = await runtime<{ proof: string }>("ownership-encode", { proof, root: witness.root });
    return encoded.proof;
  }

  /** The registry root this account's inclusion proof uses. */
  async registryRoot(): Promise<string> {
    const { root } = await runtime<{ root: string }>("ownership-witness", {
      account: {
        holderSeed: this.account.holderSeed,
        leafIndex: this.account.leafIndex,
        factor: hex32("1"),
      },
      nonce: hex32("1"),
      context: hex32("1"),
    });
    return root;
  }

  private factor(issuerSchemaId: number) {
    const factor = this.account.factors[issuerSchemaId];
    if (!factor) throw new Error(`No blinding factor for schema ${issuerSchemaId}.`);
    return factor;
  }

  private async factorForSubject(subject: string) {
    for (const id of Object.keys(this.account.factors).map(Number)) {
      if ((await this.subject(id)) === subject) return this.factor(id);
    }
    throw new Error("The subject belongs to another account.");
  }
}

function hex32(value: string) {
  return "0x" + BigInt(value).toString(16).padStart(64, "0");
}

/**
 * A stand-in for Google: an RSA-2048 key, a JWKS, and Google-shaped ID tokens.
 * `getIdToken` signs a token for `account` with the requested nonce; tests override claims.
 */
export class SyntheticGoogle implements GoogleTokenSource {
  overrides: JWTPayload = {};
  /** Signs with the untrusted key when set, to test key pinning. */
  forge = false;
  /** Every token handed out, so tests can check none reached the issuer. */
  readonly issued: string[] = [];
  private constructor(
    private readonly key: CryptoKey,
    private readonly untrusted: CryptoKey,
    readonly jwk: JWK,
    public account: { email: string; hd?: string; sub: string },
  ) {}

  static async create(account: { email: string; hd?: string; sub: string }) {
    const pair = await generateKeyPair("RS256", { modulusLength: 2048 });
    const other = await generateKeyPair("RS256", { modulusLength: 2048 });
    const jwk = { ...(await exportJWK(pair.publicKey)), kid: "synthetic-1", alg: "RS256", use: "sig" };
    return new SyntheticGoogle(pair.privateKey, other.privateKey, jwk, account);
  }

  keys = async (): Promise<JWK[]> => [this.jwk];

  async getIdToken({ clientId, nonce }: { clientId: string; nonce: string }): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const claims: JWTPayload = {
      iss: "https://accounts.google.com",
      aud: clientId,
      azp: clientId,
      sub: this.account.sub,
      iat: now,
      exp: now + 3600,
      nonce,
      email: this.account.email,
      email_verified: true,
      ...(this.account.hd === undefined ? {} : { hd: this.account.hd }),
      ...this.overrides,
    };
    const token = await this.sign(claims);
    this.issued.push(token);
    return token;
  }

  sign(claims: JWTPayload): Promise<string> {
    return new SignJWT(claims)
      .setProtectedHeader({ alg: "RS256", kid: "synthetic-1", typ: "JWT" })
      .sign(this.forge ? this.untrusted : this.key);
  }

  /** Signs exact payload bytes, for malformed-JSON tests. */
  signRaw(payload: string): Promise<string> {
    return new CompactSign(new TextEncoder().encode(payload))
      .setProtectedHeader({ alg: "RS256", kid: "synthetic-1" })
      .sign(this.key);
  }

  /** Serves the JWKS at `/keys` for the issuer, on a random loopback port. */
  serve() {
    const server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => Response.json({ keys: [this.jwk] }),
    });
    return { url: `http://127.0.0.1:${server.port}/keys`, stop: () => server.stop(true) };
  }
}
