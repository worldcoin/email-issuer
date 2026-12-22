import { $ } from "bun";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { JWK } from "jose";
import { GOOGLE_JWKS_URL } from "../sdk/client";

export const project = resolve(import.meta.dir, "..");

/** Use a fresh loopback-only database for each run with the public staging identity. */
export async function fixtureIssuer(options: Parameters<typeof testIssuer>[0]) {
  const image = "amazon/dynamodb-local@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86";
  const id = (await $`docker run --rm -d -p 127.0.0.1::8000 ${image} -jar DynamoDBLocal.jar -inMemory -sharedDb`.text()).trim();
  const stop = async () => { await $`docker stop ${id}`.quiet(); };
  try {
    const address = (await $`docker port ${id} 8000/tcp`.text()).trim();
    if (!/^127\.0\.0\.1:\d+$/.test(address)) throw new Error("Expected DynamoDB Local on loopback.");
    const table = JSON.stringify({
      TableName: "email-test", BillingMode: "PAY_PER_REQUEST",
      AttributeDefinitions: [{ AttributeName: "pk", AttributeType: "S" }],
      KeySchema: [{ AttributeName: "pk", KeyType: "HASH" }],
    });
    const endpoint = `http://${address}`;
    // Docker publishes the port before the Java server accepts HTTP requests.
    await $`curl -q -sS --noproxy '*' --retry 10 --retry-delay 1 --retry-all-errors ${endpoint}`.quiet();
    await $`curl -q -fsS --noproxy '*' --aws-sigv4 aws:amz:us-east-1:dynamodb -u local:local -H 'Content-Type: application/x-amz-json-1.0' -H 'X-Amz-Target: DynamoDB_20120810.CreateTable' -d ${table} ${endpoint}`.quiet();
    const issuer = await testIssuer({ ...options, dynamoLocalPort: Number(address.split(":")[1]) });
    return { ...issuer, close: () => issuer.close().finally(stop) };
  } catch (error) {
    await stop();
    throw error;
  }
}

export const DEFAULT_ALLOWLIST = {
  work: [
    { domain: "acme.example", organization: "Acme" },
    { domain: "hospital.example", organization: "University Hospital" },
  ],
  school: [
    { domain: "stanford.example", organization: "Stanford" },
    { domain: "hospital.example", organization: "Medical School" },
  ],
};

/**
 * Use the real staging gateway only for WalletKit; synthetic flows supply their accepted roots.
 */
export async function testIssuer(options: {
  port: number;
  clientId: string;
  googleKeys: "google" | (() => JWK[] | Response);
  allowlist?: unknown;
  dynamoLocalPort?: number;
} & ({ validRoots: Set<string> } | { gateway: "staging" })) {
  const directory = await mkdtemp(join(tmpdir(), "email-issuer-test-"));
  const keys = options.googleKeys;
  const jwks = keys === "google" ? undefined : Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch() {
      const result = keys();
      return result instanceof Response ? result : Response.json({ keys: result });
    },
  });
  const rootChecks: string[] = [];
  const gateway = "validRoots" in options ? Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(request) {
      const root = new URL(request.url).searchParams.get("root") ?? "";
      rootChecks.push(root);
      return Response.json({ valid: options.validRoots.has(root) });
    },
  }) : undefined;

  const env: Record<string, string | undefined> = {
    ...process.env,
    // Empty (not unset) also prevents dotenvy from repopulating these in the issuer.
    GOOGLE_DESKTOP_CLIENT_ID: "",
    GOOGLE_DESKTOP_CLIENT_SECRET: "",
    DYNAMODB_TABLE: "",
    RUSTC_WRAPPER: "",
    RUSTFLAGS: "",
    RUST_LOG: "email_issuer=warn",
    ENVIRONMENT: "staging",
    LISTEN_ADDR: `127.0.0.1:${options.port}`,
    PUBLIC_URL: `http://localhost:${options.port}`,
    CORS_ORIGINS: undefined,
    WORLD_ID_GATEWAY_URL: gateway
      ? `http://127.0.0.1:${gateway.port}/is-valid-root`
      : "https://gateway.id-infra.worldcoin.dev/is-valid-root",
    GOOGLE_JWKS_URL: jwks ? `http://127.0.0.1:${jwks.port}/keys` : GOOGLE_JWKS_URL,
    GOOGLE_CLIENT_ID: options.clientId,
    ISSUER_SCHEMA_ID_WORK: undefined,
    ISSUER_SCHEMA_ID_SCHOOL: undefined,
    ISSUER_SECRET_SIGNING_KEY: undefined,
    UNIQUENESS_KEY: undefined,
    ALLOWLIST_PATH: undefined,
    ALLOWLIST_WORK: undefined,
    ALLOWLIST_SCHOOL: undefined,
    ALLOWLIST_JSON: JSON.stringify(options.allowlist ?? DEFAULT_ALLOWLIST),
    PRIVATE_DIR: directory,
    PROVEKIT_CLI: undefined,
    OWNERSHIP_KEY: undefined,
    EVIDENCE_VERIFIER: undefined,
  };
  if (options.dynamoLocalPort !== undefined) {
    const port = options.dynamoLocalPort;
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid DynamoDB Local port.");
    Object.assign(env, {
      DYNAMODB_TABLE: "email-test",
      AWS_ENDPOINT_URL_DYNAMODB: `http://127.0.0.1:${port}`,
      AWS_REGION: "us-east-1",
      AWS_ACCESS_KEY_ID: "local",
      AWS_SECRET_ACCESS_KEY: "local",
      AWS_SESSION_TOKEN: "",
      ISSUER_SECRET_SIGNING_KEY: crypto.getRandomValues(new Uint8Array(32)).toHex(),
      UNIQUENESS_KEY: crypto.getRandomValues(new Uint8Array(32)).toHex(),
    });
  }
  const child = Bun.spawn(["cargo", "run", "--offline", "--locked", "--quiet", "--bin", "email-issuer"], {
    cwd: project,
    env,
    stdout: jwks ? "inherit" : "ignore",
    stderr: jwks ? "inherit" : "ignore",
  });

  const close = async () => {
    child.kill();
    await child.exited;
    jwks?.stop(true);
    gateway?.stop(true);
    await rm(directory, { recursive: true, force: true });
  };

  const url = `http://localhost:${options.port}`;
  try {
    for (let attempt = 0; ; attempt++) {
      if (child.exitCode !== null) throw new Error("The test issuer did not start.");
      const ready = await fetch(`${url}/ready`)
        .then((response) => response.ok)
        .catch(() => false);
      if (ready) break;
      if (attempt >= 1200) throw new Error("The test issuer did not become ready.");
      await Bun.sleep(250);
    }
    return { url, close, rootChecks };
  } catch (error) {
    await close();
    throw error;
  }
}
