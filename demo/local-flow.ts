/**
 * Runs the whole client flow locally: synthetic Google sign-in, local ProveKit evidence proof,
 * real WIP-103 ownership proof, and issuance by the real issuer binary.
 *
 *   bun demo/local-flow.ts [--email Ada+lab@Stanford.example] [--hd stanford.example]
 *                          [--prefer work|school] [--runs 5]
 *
 * Google's signing key and the World ID registry are synthetic. Every proof is real.
 */
import { parseArgs } from "node:util";
import { EmailCredentialClient, EmailIssuer } from "../sdk/client";
import { PATHS, ProveKitCliProver, SyntheticGoogle, TestAuthenticator } from "../sdk/local";
import { wasmRuntime } from "../sdk/runtime";
import type { Category } from "../sdk/types";
import { testIssuer } from "./local-issuer";

const { values } = parseArgs({
  options: {
    email: { type: "string", default: "Ada.Lovelace+lab@Stanford.example" },
    hd: { type: "string" },
    prefer: { type: "string" },
    runs: { type: "string", default: "1" },
    port: { type: "string", default: "4197" },
  },
});
const runs = Number(values.runs);
const clientId = "local-flow.apps.googleusercontent.com";
const domain = values.email!.split("@")[1]!.toLowerCase();
const google = await SyntheticGoogle.create({
  email: values.email!,
  hd: values.hd ?? domain,
  sub: "synthetic-google-user",
});
const validRoots = new Set<string>();
const issuer = await testIssuer({
  port: Number(values.port),
  clientId,
  googleKeys: () => [google.jwk],
  validRoots,
});
const runtime = await wasmRuntime(await Bun.file(PATHS.wasm).arrayBuffer());
const prover = new ProveKitCliProver();

try {
  for (let run = 1; run <= runs; run++) {
    // A fresh synthetic World ID and address per run, so every run is a new enrollment.
    if (runs > 1) {
      const [local, host] = values.email!.split("@");
      google.account = { ...google.account, email: `${local!.split("+")[0]}.${run}@${host}` };
    }
    const authenticator = new TestAuthenticator({
      holderSeed: Array(32).fill(run),
      leafIndex: 100 + run,
      factors: { 65001: hex(1_000 + run), 65002: hex(2_000 + run) },
    });
    validRoots.add(await authenticator.registryRoot());
    const client = new EmailCredentialClient({
      issuer: new EmailIssuer(issuer.url),
      google,
      authenticator,
      prover,
      runtime,
      googleKeys: google.keys,
      expected: { googleClientId: clientId },
    });

    const started = performance.now();
    const signIn = await client.signIn({ categories: ["work", "school"] });
    const stored = await client.issue(signIn, values.prefer as Category | undefined);
    const total = performance.now() - started;
    const proof = prover.runs.at(-1)!;
    const ownership = authenticator.runs.at(-1)!;
    console.log(
      `run ${run}: issued ${stored.category} (schema ${stored.issuerSchemaId}) for ${stored.email}; ` +
        `evidence proof ${ms(proof.wallMs)} / ${mib(proof.maxRssKb)}, ` +
        `ownership proof ${ms(ownership.wallMs)} / ${mib(ownership.maxRssKb)}, total ${ms(total)}`,
    );
    if (run === runs) {
      const { email, emailSalt, credential, ...rest } = stored;
      console.log("kept on the device:", { ...rest, email, emailSalt: `${emailSalt.slice(0, 10)}…`, credential: `${credential.length} Base64 chars` });
    }
  }
  if (runs > 1) {
    const wall = prover.runs.map((run) => run.wallMs).sort((a, b) => a - b);
    const rss = prover.runs.map((run) => run.maxRssKb ?? 0).sort((a, b) => a - b);
    console.log(
      `evidence prover over ${runs} runs: wall min ${ms(wall[0]!)}, median ${ms(wall[wall.length >> 1]!)}, ` +
        `max ${ms(wall.at(-1)!)}; peak RSS median ${mib(rss[rss.length >> 1])}, max ${mib(rss.at(-1))}`,
    );
  }
} finally {
  await issuer.close();
}

// Bun can keep the CLI alive after the local servers and subprocess have closed.
process.exit(0);

function hex(value: number) {
  return "0x" + value.toString(16).padStart(64, "0");
}
function ms(value: number) {
  return `${(value / 1000).toFixed(2)} s`;
}
function mib(kb?: number) {
  return kb ? `${Math.round(kb / 1024)} MiB` : "n/a";
}
