import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { exportJWK, generateKeyPair, SignJWT, type JWTPayload } from "jose";

export const project = resolve(import.meta.dir, "..");

export async function testIssuer(
  port: number,
  walletUrl: string,
  gateway = "http://localhost:4188/is-valid-root",
) {
  const directory = await mkdtemp(join(tmpdir(), "email-issuer-test-"));
  await Bun.write(
    join(directory, "google-client.json"),
    JSON.stringify({
      installed: {
        client_id: "browser-test-client",
        client_secret: "browser-test-secret",
      },
    }),
  );

  const pair = await generateKeyPair("RS256");
  const wrong = await generateKeyPair("RS256");
  const key = { ...(await exportJWK(pair.publicKey)), kid: "test", alg: "RS256" };
  let exchanges = 0;

  const provider = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      if (new URL(request.url).pathname === "/keys") {
        return Response.json({ keys: [key] });
      }
      const body = new URLSearchParams(await request.text());
      exchanges++;

      const rawCode = body.get("code");
      const rawVerifier = body.get("code_verifier");
      if (!rawCode || !rawVerifier) {
        return new Response(null, { status: 400 });
      }
      const code = JSON.parse(Buffer.from(rawCode, "base64url").toString()) as {
        nonce: string;
        challenge: string;
        claims?: JWTPayload;
        forged?: boolean;
      };
      const expectedChallenge = createHash("sha256").update(rawVerifier).digest("base64url");
      if (
        expectedChallenge !== code.challenge ||
        body.get("client_id") !== "browser-test-client" ||
        body.get("client_secret") !== "browser-test-secret" ||
        body.get("redirect_uri") !== `http://localhost:${port}/v1/google/callback`
      ) {
        return new Response(null, { status: 400 });
      }

      const now = Math.floor(Date.now() / 1000);
      const token = await new SignJWT({
        iss: "https://accounts.google.com",
        aud: "browser-test-client",
        sub: "browser-test-user",
        iat: now,
        exp: now + 300,
        nonce: code.nonce,
        email: "Owner+demo@gmail.com",
        email_verified: true,
        ...code.claims,
      })
        .setProtectedHeader({ alg: "RS256", kid: "test" })
        .sign(code.forged ? wrong.privateKey : pair.privateKey);

      return Response.json({
        id_token: token,
        access_token: "discard-me",
        refresh_token: "discard-me-too",
      });
    },
  });

  const child = Bun.spawn(["cargo", "run", "--locked", "--example", "test-server"], {
    cwd: project,
    env: {
      ...process.env,
      RUSTC_WRAPPER: "",
      RUSTFLAGS: "",
      LISTEN_ADDR: `127.0.0.1:${port}`,
      PUBLIC_URL: `http://localhost:${port}`,
      WALLET_URL: walletUrl,
      PRIVATE_DIR: directory,
      TEST_PROVIDER_URL: `http://localhost:${provider.port}`,
      TEST_GATEWAY_URL: gateway,
    },
    stdout: "inherit",
    stderr: "inherit",
  });

  const close = async () => {
    child.kill();
    await child.exited;
    provider.stop(true);
    await rm(directory, { recursive: true, force: true });
  };

  try {
    for (let attempt = 0; ; attempt++) {
      if (child.exitCode !== null) {
        throw new Error("The test issuer did not start.");
      }
      const healthy = await fetch(`http://localhost:${port}/health`)
        .then((response) => response.ok)
        .catch(() => false);
      if (healthy) {
        break;
      }
      if (attempt >= 240) {
        throw new Error("The test issuer did not become ready.");
      }
      await Bun.sleep(250);
    }
    return {
      url: `http://localhost:${port}`,
      close,
      exchanges: () => exchanges,
      googleKeys: async () => [key],
    };
  } catch (error) {
    await close();
    throw error;
  }
}
