import { join, resolve } from "node:path";
import type { IssuerMetadata } from "../sdk/client";
import {
  isValidDomain,
  randomField,
  type Fixture,
  type IssuanceRecord,
  type ProofRequest,
  type PublicKeyCoords,
} from "../sdk/types";
import { createGoogleKeyFetcher, verifyIssuance, type GoogleKeyFetcher } from "./issuance";
import { checkPublicInputs } from "./policy";
import {
  checkCommitment,
  HttpError,
  isStagingRootValid,
  verifyOwnership,
  verifyProof,
} from "./verification";

const PROJECT_ROOT = resolve(import.meta.dir, "..");
const REQUEST_TTL_SECS = 120;
const MAX_ACTIVE_REQUESTS = 128;
const MAX_BODY_BYTES = 3_000_000;

interface PendingVerification {
  challenge: ProofRequest;
  issuer: PublicKeyCoords;
  issuerSchemaId: number;
  holder: string;
  live: boolean;
}

export interface VerifierOptions {
  port?: number;
  walletOrigin?: string;
  issuerUrl?: string;
  validRoot?: (root: string) => Promise<boolean>;
  googleKeys?: GoogleKeyFetcher;
}

async function ensureRequiredFiles(paths: readonly string[]) {
  for (const filePath of paths) {
    if (!(await Bun.file(filePath).exists())) {
      throw new Error(`Missing required verifier artifact: ${filePath}. Run 'bun run setup' first.`);
    }
  }
}

function resolvePort(portOption?: number): number {
  const port = portOption ?? Number(process.env.VERIFIER_PORT ?? 4181);
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new Error("Invalid VERIFIER_PORT.");
  }
  return port;
}

export async function startVerifier(options: VerifierOptions = {}) {
  const fixturePath = join(PROJECT_ROOT, "artifacts/fixture.json");
  const cli = resolve(
    process.env.PROVEKIT_CLI ?? join(PROJECT_ROOT, "proof/.tools/bin/provekit-cli"),
  );
  const verifierKey = (name: string) => join(PROJECT_ROOT, `artifacts/${name}.pkv`);
  const runtime = join(PROJECT_ROOT, "proof/runtime/target/release/email-poc-runtime");

  await ensureRequiredFiles([
    fixturePath,
    cli,
    runtime,
    verifierKey("email"),
    verifierKey("live-email"),
    verifierKey("ownership"),
    verifierKey("issuance"),
  ]);

  const fixture = (await Bun.file(fixturePath).json()) as Fixture;
  const validRoot = options.validRoot ?? isStagingRootValid;
  const keys = options.googleKeys ?? createGoogleKeyFetcher();
  const allowedOrigin = options.walletOrigin ?? process.env.WALLET_ORIGIN ?? "http://localhost:4173";
  const issuerUrl = options.issuerUrl ?? process.env.ISSUER_URL ?? "http://localhost:4180";
  const port = resolvePort(options.port);

  const metadataResponse = await fetch(new URL("/v1/issuer", issuerUrl), {
    signal: AbortSignal.timeout(5_000),
    redirect: "error",
  });
  if (!metadataResponse.ok) {
    throw new Error("Start the email issuer before the demo verifier.");
  }
  const configured = (await metadataResponse.json()) as IssuerMetadata;
  const requests = new Map<string, PendingVerification>();

  const handleIssuanceVerify = async (request: Request) => {
    if (!configured.googleClientId) {
      throw new HttpError(503, "The email issuer has no Google client configured.");
    }
    const record = (await request.json()) as IssuanceRecord;
    const verified = await verifyIssuance(record, {
      clientId: configured.googleClientId,
      issuer: configured.issuer,
      allowedSchemaIds: [configured.schemas.work, configured.schemas.school],
      cli,
      verifier: verifierKey("issuance"),
      keys,
    });
    return Response.json(verified);
  };

  const handleProofRequest = async (request: Request, audienceOrigin: string) => {
    const input = (await request.json()) as {
      domain?: unknown;
      discloseEmail?: unknown;
      issuerSchemaId?: unknown;
      accountRoot?: unknown;
      holderCommitment?: unknown;
      genesisIssuedAtMin?: unknown;
    };
    if (
      !input ||
      typeof input !== "object" ||
      typeof input.domain !== "string" ||
      !isValidDomain(input.domain) ||
      typeof input.discloseEmail !== "boolean"
    ) {
      throw new HttpError(400, "Enter a lowercase domain and a disclosure choice.");
    }
    const genesisIssuedAtMin = input.genesisIssuedAtMin ?? 0;
    if (
      typeof genesisIssuedAtMin !== "number" ||
      !Number.isSafeInteger(genesisIssuedAtMin) ||
      genesisIssuedAtMin < 0
    ) {
      throw new HttpError(400, "Invalid minimum enrollment time.");
    }

    const live = input.holderCommitment !== undefined;
    const holder = live ? checkCommitment(input.holderCommitment) : fixture.account_root;
    if (!live && input.accountRoot !== fixture.account_root) {
      throw new HttpError(400, "Open your World ID and issue a new email credential.");
    }
    const allowedLiveSchemas = [configured.schemas.work, configured.schemas.school];
    let issuerSchemaId = live ? configured.schemas.work : fixture.issuerSchemaId;
    if (live && input.issuerSchemaId !== undefined) {
      if (
        typeof input.issuerSchemaId !== "number" ||
        !allowedLiveSchemas.includes(input.issuerSchemaId)
      ) {
        throw new HttpError(400, "Unsupported email credential schema.");
      }
      issuerSchemaId = input.issuerSchemaId;
    }

    const now = Math.floor(Date.now() / 1000);
    for (const [nonce, entry] of requests) {
      if (now - Number(entry.challenge.now) > REQUEST_TTL_SECS) {
        requests.delete(nonce);
      }
    }
    if (requests.size >= MAX_ACTIVE_REQUESTS) {
      throw new HttpError(429, "Too many active requests. Wait two minutes.");
    }

    const nonce = BigInt(randomField()).toString();
    const originDigest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(audienceOrigin),
    );
    const audience = BigInt(
      "0x" + Buffer.from(originDigest).subarray(0, 31).toString("hex"),
    ).toString();

    const challenge: ProofRequest = {
      nonce,
      audience,
      now: String(now),
      genesisIssuedAtMin: String(genesisIssuedAtMin),
      domain: input.domain,
      discloseEmail: input.discloseEmail,
      issuerSchemaId,
      ...(live ? { ownershipContext: randomField() } : {}),
    };
    requests.set(nonce, {
      challenge,
      issuer: live ? configured.issuer : fixture.issuer,
      issuerSchemaId,
      holder,
      live,
    });
    return Response.json(challenge);
  };

  const handleProofVerify = async (request: Request) => {
    const input = (await request.json()) as {
      nonce?: unknown;
      proof?: unknown;
      ownershipProof?: unknown;
    };
    if (!input || typeof input !== "object" || typeof input.nonce !== "string") {
      throw new HttpError(400, "The request is unknown or already used.");
    }

    const saved = requests.get(input.nonce);
    if (!saved) {
      throw new HttpError(400, "The request is unknown or already used.");
    }
    requests.delete(input.nonce);

    const { challenge } = saved;
    if (Math.floor(Date.now() / 1000) - Number(challenge.now) > REQUEST_TTL_SECS) {
      throw new HttpError(400, "The request expired. Create a new proof.");
    }

    const result = checkPublicInputs(input.proof, challenge, saved);
    if (saved.live) {
      if (typeof input.ownershipProof !== "string" || !challenge.ownershipContext) {
        throw new HttpError(400, "Invalid account proof.");
      }
      await verifyOwnership(
        { subject: saved.holder, proof: input.ownershipProof },
        { nonce: challenge.nonce, context: challenge.ownershipContext },
        runtime,
        cli,
        verifierKey("ownership"),
        validRoot,
      );
    }

    await verifyProof(cli, verifierKey(saved.live ? "live-email" : "email"), input.proof);
    return Response.json(result);
  };

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port,
    maxRequestBodySize: MAX_BODY_BYTES,
    async fetch(request) {
      const url = new URL(request.url);
      let response: Response;
      try {
        if (!["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)) {
          throw new HttpError(400, "Use a local address.");
        }
        const requestOrigin = request.headers.get("Origin");
        if (requestOrigin !== null && requestOrigin !== allowedOrigin) {
          throw new HttpError(403, "Wrong request origin.");
        }
        if (request.method === "OPTIONS") {
          return new Response(null, { status: 204, headers: corsHeaders(allowedOrigin) });
        }

        if (url.pathname === "/api/email-poc/issuance/verify" && request.method === "POST") {
          response = await handleIssuanceVerify(request);
        } else if (url.pathname === "/api/email-poc/request" && request.method === "POST") {
          response = await handleProofRequest(request, url.origin);
        } else if (url.pathname === "/api/email-poc/verify" && request.method === "POST") {
          response = await handleProofVerify(request);
        } else {
          response = Response.json({ error: "Not found" }, { status: 404 });
        }
      } catch (error) {
        const status = error instanceof HttpError ? error.status : 400;
        const message = error instanceof Error ? error.message : "The request failed.";
        response = Response.json({ error: message }, { status });
      }

      const headers = new Headers(response.headers);
      for (const [name, value] of Object.entries(corsHeaders(allowedOrigin))) {
        headers.set(name, value);
      }
      headers.set("Cache-Control", "no-store");
      headers.set("X-Content-Type-Options", "nosniff");
      return new Response(response.body, { status: response.status, headers });
    },
  });

  return { server, close: () => server.stop(true) };
}

function corsHeaders(origin: string) {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type",
    Vary: "Origin",
  };
}

if (import.meta.main) {
  const app = await startVerifier();
  console.log(`Email demo verifier: http://localhost:${app.server.port}`);
}
