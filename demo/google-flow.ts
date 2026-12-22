/** Run on the same laptop as the browser. Never use a personal or production account. */
import { parseArgs } from "node:util";
import { EmailCredentialClient, EmailIssuer, randomField } from "../sdk/client";
import { PATHS, ProveKitCliProver, TestAuthenticator } from "../sdk/local";
import { wasmRuntime } from "../sdk/runtime";
import { WalletKitAuthenticator } from "../sdk/walletkit";
import { GoogleDesktopOAuth } from "./google-oauth";
import { GoogleWeb } from "./google-web";
import { fixtureIssuer, testIssuer } from "./local-issuer";

async function main() {
  const { values } = parseArgs({
    options: {
      "test-workspace": { type: "boolean" },
      "accept-deterministic-digest": { type: "boolean" },
      "walletkit-staging": { type: "string" },
      "walletkit-fixture": { type: "boolean" },
      web: { type: "boolean" },
      domain: { type: "string" },
      hd: { type: "string" },
      category: { type: "string", default: "work" },
      port: { type: "string", default: "4198" },
    },
  });
  const domain = values.domain?.trim().toLowerCase();
  const hd = values.hd?.trim().toLowerCase() ?? domain;
  const category = values.category;
  const port = Number(values.port);
  const seedFile = values["walletkit-staging"];
  const fixture = values["walletkit-fixture"];
  console.error("Use only a synthetic Google Workspace test account. The local issuer receives a deterministic email digest that can be guessed or linked across runs.");
  if (!values["test-workspace"] || !values["accept-deterministic-digest"] || !domain || !hd ||
      seedFile === "" || (fixture && seedFile) || (category !== "work" && category !== "school") || !Number.isInteger(port) || port < 1 || port > 65535) {
    console.error("Usage: bun demo/google-flow.ts [--web] --test-workspace --accept-deterministic-digest --domain DOMAIN [--hd HOSTED_DOMAIN] [--category work|school] [--port PORT] [--walletkit-fixture | --walletkit-staging TEST_SEED_FILE]");
    return 1;
  }

  const clientId = (values.web ? process.env.GOOGLE_WEB_CLIENT_ID : process.env.GOOGLE_DESKTOP_CLIENT_ID)?.trim();
  const clientSecret = process.env.GOOGLE_DESKTOP_CLIENT_SECRET?.trim();
  // The authenticator and local prover also spawn subprocesses.
  delete process.env.GOOGLE_DESKTOP_CLIENT_ID;
  delete process.env.GOOGLE_DESKTOP_CLIENT_SECRET;
  if (!clientId) {
    console.error(values.web ? "Set GOOGLE_WEB_CLIENT_ID locally." : "Set GOOGLE_DESKTOP_CLIENT_ID and, if required by Google, GOOGLE_DESKTOP_CLIENT_SECRET locally.");
    return 1;
  }

  const runtime = await wasmRuntime(await Bun.file(PATHS.wasm).arrayBuffer());
  const synthetic = seedFile || fixture ? undefined : new TestAuthenticator({
    holderSeed: Array.from(crypto.getRandomValues(new Uint8Array(32))),
    leafIndex: 101,
    factors: { 65001: randomField(), 65002: randomField() },
  });
  const startIssuer = fixture ? fixtureIssuer : testIssuer;
  const issuer = await startIssuer({
    port,
    clientId,
    googleKeys: "google",
    ...(synthetic ? { validRoots: new Set([await synthetic.registryRoot()]) } : { gateway: "staging" as const }),
    allowlist: { [category]: [{ domain, hd }] },
  });
  let wallet: WalletKitAuthenticator | undefined;
  const web = values.web ? new GoogleWeb(domain) : undefined;
  let verified: "work" | "school" | null = null;
  try {
    if (seedFile || fixture) {
      console.error(fixture ? "Using WalletKit's public, shared staging World ID. Test accounts only." : "Using a private staging test World ID.");
      wallet = new WalletKitAuthenticator(seedFile ? { seedFile } : { stagingFixture: true });
    }
    const client = new EmailCredentialClient({
      issuer: new EmailIssuer(issuer.url),
      expected: { googleClientId: clientId, deployment: issuer.url },
      google: web ?? new GoogleDesktopOAuth({
        clientSecret,
        showUrl: (url) => console.log(`Open in this laptop's browser within three minutes. Do not share this link:\n${url}`),
      }),
      authenticator: wallet ?? synthetic!,
      prover: new ProveKitCliProver(),
      runtime: {
        ...runtime,
        async evidenceWitness(inputs) {
          // Stop before proving or sending a digest for a different Workspace.
          const witness = await runtime.evidenceWitness(inputs);
          if (witness.statement.domain !== domain || witness.statement.hd !== hd) {
            throw new Error("Unexpected test Workspace.");
          }
          return witness;
        },
      },
    });
    const signIn = await client.signIn({ categories: ["work", "school"] });
    const stored = await client.issue(signIn, category);
    verified = stored.category;
    console.log(`Issued and verified a local ${stored.category} credential for the ${wallet ? "WalletKit staging" : "synthetic"} World ID.`);
    return 0;
  } finally {
    await Promise.all([web?.finish(verified), issuer.close(), wallet?.close()]);
  }
}

process.exit(await main().catch(() => {
  // Provider, SDK and prover exceptions may contain private data.
  console.error("Google flow failed. Check the Workspace domain, OAuth client and local proof setup.");
  return 1;
}));
