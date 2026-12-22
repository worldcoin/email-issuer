/** Opt-in live World ID check. The issuer, database and Google signing keys are local. */
import assert from "node:assert/strict";
import { EmailCredentialClient, EmailIssuer } from "../sdk/client";
import { PATHS, ProveKitCliProver, SyntheticGoogle } from "../sdk/local";
import { wasmRuntime } from "../sdk/runtime";
import { WalletKitAuthenticator } from "../sdk/walletkit";
import { fixtureIssuer } from "./local-issuer";

async function run() {
  const google = await SyntheticGoogle.create({ email: "test@acme.example", hd: "acme.example", sub: "test" });
  const clientId = "fixture.apps.googleusercontent.com";
  const issuer = await fixtureIssuer({
    port: 4199, clientId, googleKeys: () => [google.jwk], gateway: "staging",
  });
  let wallet: WalletKitAuthenticator | undefined;
  try {
    wallet = new WalletKitAuthenticator({ stagingFixture: true });
    const client = new EmailCredentialClient({
      issuer: new EmailIssuer(issuer.url), authenticator: wallet, google, googleKeys: google.keys,
      prover: new ProveKitCliProver(), runtime: await wasmRuntime(await Bun.file(PATHS.wasm).arrayBuffer()),
      expected: { googleClientId: clientId, deployment: issuer.url },
    });
    for (const [category, domain] of [["work", "acme.example"], ["school", "stanford.example"]] as const) {
      google.account = { email: `test@${domain}`, hd: domain, sub: category };
      const signIn = await client.signIn({ categories: ["work", "school"] });
      const result = await client.issue(signIn);
      assert.equal(result.category, category);
      assert.equal(result.issuerSchemaId, category === "work" ? 65001 : 65002);
      console.log(`Verified ${category} with WalletKit staging and DynamoDB Local.`, result.timings);
    }
  } finally {
    await Promise.all([issuer.close(), wallet?.close()]);
  }
}

await run();
process.exit(0);
