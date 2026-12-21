import { createHash } from "node:crypto";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const tools = join(root, "proof/.tools");
const runtime = join(root, "proof/runtime");
const provekitCli = join(tools, "bin/provekit-cli");
const wasmBindgen = join(tools, "bin/wasm-bindgen");
const manifestPath = join(root, "proof/artifacts.json");

const versions = {
  protocol: "aa064d1f9179dcdbcec773bf34a67d8bbf406714",
  provekit: "00cbd7daba13e6ee1ee05d0b4a096a9ea0427ac4",
  nativeToolchain: "nightly-2026-03-04",
  wasmToolchain: "nightly-2026-11-09",
  bindgen: "0.2.130",
  jsonParser: "cd89cde31e373bde41bfc8a77ef61340ee337239",
};

const trackedArtifacts = [
  "proof/circuit/src/main.nr",
  "proof/email-claims/src/lib.nr",
  "proof/live-circuit/src/main.nr",
  "proof/issuance/src/main.nr",
  "proof/.tools/noir-json-parser/src/json.nr",
  "proof/.tools/noir-json-parser/src/lib.nr",
  "proof/.tools/noir-json-parser/src/get_string.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/authentication.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/constants.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/credential.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/lib.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/merkle.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/oprf.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/session.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/tests.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/types.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/utils.nr",
  "proof/.tools/world-id-protocol/crates/proof/noir/world-id-components/src/var_hash.nr",
  "artifacts/email.pkp",
  "artifacts/email.pkv",
  "artifacts/live-email.pkp",
  "artifacts/live-email.pkv",
  "artifacts/issuance.pkp",
  "artifacts/issuance.pkv",
  "artifacts/ownership.pkv",
  "sdk/runtime/email_poc_runtime_bg.wasm",
] as const;

const args = new Set(process.argv.slice(2));
if (args.has("--check")) {
  await verifyArtifacts();
  process.exit(0);
}

const runtimeOnly = args.has("--runtime-only");
const toolsOnly = args.has("--tools-only");

if (!runtimeOnly) {
  await mkdir(join(tools, "bin"), { recursive: true });
  await fetchSource("world-id-protocol", "worldcoin/world-id-protocol", versions.protocol);
  await fetchSource("provekit", "worldfnd/provekit", versions.provekit);
  await fetchSource("noir-json-parser", "noir-lang/noir_json_parser", versions.jsonParser);

  await applyVerifiedPatches(join(tools, "noir-json-parser/src/json.nr"), [
    ["index.assert_max_bit_size::<8>();", "index.assert_max_bit_size::<16>();"],
    ["let updated_transcript = unsafe {", "let updated_transcript = {"],
    ["unconstrained fn __capture_missing_tokens", "fn __capture_missing_tokens"],
  ]);
  await applyVerifiedPatches(join(tools, "noir-json-parser/src/lib.nr"), [
    [
      "pub type JSON512b = JSON<512, 20, 64, 33, 2>;",
      "pub type JSON256b = JSON<256, 12, 24, 9, 1>;\npub type JSON512b = JSON<512, 20, 64, 33, 2>;",
    ],
    [
      "pub type JSON1kb = JSON<1024, 37, 128, 65, 2>;",
      "pub type JSON1kb = JSON<1024, 37, 128, 65, 2>;\npub type JSON1kbJwt = JSON<1024, 37, 128, 49, 1>;",
    ],
  ]);
  await applyVerifiedPatches(join(tools, "noir-json-parser/src/get_string.nr"), [
    [
      `    /// If the root JSON is an object, extracts the \`JSONValue\` given by \`key\`.
    ///
    /// Reverts if the key does not exist.`,
      `    /// Asserts that \`key\` exists at the root object, is a JSON string, and has non-zero length,
    /// without slicing or unpacking its bytes.
    pub fn assert_nonempty_string<K>(self, key: K)
    where
        K: KeyHashable,
    {
        let entry = self.get_json_entry_unchecked(key);
        assert_eq(
            entry.entry_type,
            STRING_TOKEN as Field,
            "assert_nonempty_string: entry exists but is not a string!",
        );
        assert(entry.json_length != 0, "assert_nonempty_string: string is empty!");
    }

    /// If the root JSON is an object, extracts the \`JSONValue\` given by \`key\`.
    ///
    /// Reverts if the key does not exist.`,
    ],
  ]);

  const wasmLibrary = join(tools, "provekit/tooling/provekit-wasm/src/lib.rs");
  const wasmSource = await readFile(wasmLibrary, "utf8");
  if (!wasmSource.includes("pub use prover::Prover;")) {
    await writeFile(
      wasmLibrary,
      `${wasmSource}\npub use prover::Prover;\npub use verifier::Verifier;\n`,
    );
  }

  await run("rustup", ["toolchain", "install", versions.nativeToolchain, "--profile", "minimal"]);
  if (!toolsOnly) {
    await run("rustup", [
      "toolchain",
      "install",
      versions.wasmToolchain,
      "--profile",
      "minimal",
      "--component",
      "rust-src",
      "--target",
      "wasm32-unknown-unknown",
    ]);
  }

  await run(
    "cargo",
    [
      `+${versions.nativeToolchain}`,
      "build",
      "--locked",
      "--profile",
      "release-fast",
      "--bin",
      "provekit-cli",
    ],
    join(tools, "provekit"),
  );
  await copyFile(join(tools, "provekit/target/release-fast/provekit-cli"), provekitCli);

  if (toolsOnly) {
    console.log("Pinned proof sources and provekit-cli are ready.");
    process.exit(0);
  }

  await run(provekitCli, [
    "prepare",
    "proof/circuit",
    "--deny-warnings",
    "--pkp",
    "artifacts/email.pkp",
    "--pkv",
    "artifacts/email.pkv",
  ]);
  await run(provekitCli, [
    "prepare",
    "proof/live-circuit",
    "--deny-warnings",
    "--pkp",
    "artifacts/live-email.pkp",
    "--pkv",
    "artifacts/live-email.pkv",
  ]);
  await run(provekitCli, [
    "prepare",
    "proof/issuance",
    "--deny-warnings",
    "--pkp",
    "artifacts/issuance.pkp",
    "--pkv",
    "artifacts/issuance.pkv",
  ]);
  await run(provekitCli, [
    "prepare",
    "proof/.tools/world-id-protocol/crates/proof/noir/ownership-proof",
    "--pkp",
    "proof/.tools/ownership.pkp",
    "--pkv",
    "artifacts/ownership.pkv",
  ]);
}

await buildRuntime();
await writeManifest();
console.log("The email proof tools are ready. Start the Rust issuer and the demo verifier.");

async function buildRuntime() {
  await run("cargo", [`+${versions.wasmToolchain}`, "build", "--locked", "--release"], runtime);
  const fixtureProcess = Bun.spawn([join(runtime, "target/release/email-poc-runtime")], {
    stdout: "pipe",
    stderr: "inherit",
  });
  const fixtureText = await new Response(fixtureProcess.stdout).text();
  if ((await fixtureProcess.exited) !== 0) {
    throw new Error("Test credential generation failed.");
  }
  await writeFile(join(root, "artifacts/fixture.json"), fixtureText);

  await run(
    "cargo",
    [
      `+${versions.wasmToolchain}`,
      "build",
      "--locked",
      "--release",
      "--lib",
      "--target",
      "wasm32-unknown-unknown",
      "-Z",
      "build-std=panic_abort,std",
    ],
    runtime,
  );

  await ensureWasmBindgen();
  await run(wasmBindgen, [
    "--target",
    "web",
    "--out-dir",
    "sdk/runtime",
    "proof/runtime/target/wasm32-unknown-unknown/release/email_poc_runtime.wasm",
  ]);
  await writeFile(
    join(root, "sdk/runtime/package.json"),
    JSON.stringify(
      {
        name: "email-poc-runtime",
        type: "module",
        main: "email_poc_runtime.js",
        types: "email_poc_runtime.d.ts",
        private: true,
      },
      null,
      2,
    ) + "\n",
  );
}

async function ensureWasmBindgen() {
  if (await Bun.file(wasmBindgen).exists()) {
    const check = Bun.spawn([wasmBindgen, "--version"], { stdout: "pipe", stderr: "ignore" });
    const output = (await new Response(check.stdout).text()).trim();
    if ((await check.exited) === 0 && output === `wasm-bindgen ${versions.bindgen}`) {
      return;
    }
  }

  const hostTarget = resolveBindgenTarget();
  const bindgenArchive = `wasm-bindgen-${versions.bindgen}-${hostTarget}.tar.gz`;
  const bindgenReleaseUrl = `https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${versions.bindgen}`;

  await run("curl", ["-fsSL", `${bindgenReleaseUrl}/${bindgenArchive}`, "-o", join(tools, bindgenArchive)]);
  await run("curl", [
    "-fsSL",
    `${bindgenReleaseUrl}/${bindgenArchive}.sha256sum`,
    "-o",
    join(tools, `${bindgenArchive}.sha256sum`),
  ]);

  const expectedChecksum = (await readFile(join(tools, `${bindgenArchive}.sha256sum`), "utf8"))
    .trim()
    .split(/\s+/)[0];
  const actualChecksum = await sha256File(join(tools, bindgenArchive));
  if (actualChecksum !== expectedChecksum) {
    throw new Error("The binding tool checksum does not match.");
  }

  await run("tar", ["-xzf", join(tools, bindgenArchive), "-C", join(tools, "bin"), "--strip-components=1"]);
}

function resolveBindgenTarget(): string {
  const arch = process.arch === "arm64" ? "aarch64" : process.arch === "x64" ? "x86_64" : null;
  if (!arch) {
    throw new Error(`Unsupported CPU architecture: ${process.arch}`);
  }
  if (process.platform === "darwin") {
    return `${arch}-apple-darwin`;
  }
  if (process.platform === "linux") {
    return `${arch}-unknown-linux-musl`;
  }
  throw new Error(`Unsupported platform: ${process.platform}`);
}

async function applyVerifiedPatches(filePath: string, patches: readonly [string, string][]) {
  let source = await readFile(filePath, "utf8");
  for (const [before, after] of patches) {
    if (source.includes(after) && (!before.includes(after) || !source.includes(before))) {
      continue;
    }
    if (!source.includes(before)) {
      throw new Error(`Expected patch target not found in ${filePath}: ${before}`);
    }
    source = source.replace(before, after);
  }
  await writeFile(filePath, source);
}

async function writeManifest() {
  const hashes: Record<string, string> = {};
  for (const file of trackedArtifacts) {
    hashes[file] = await sha256File(join(root, file));
  }
  await writeFile(manifestPath, JSON.stringify({ ...versions, hashes }, null, 2) + "\n");
}

async function verifyArtifacts() {
  const manifest = JSON.parse(await readFile(manifestPath, "utf8")) as {
    hashes?: Record<string, string>;
  };
  if (!manifest.hashes || typeof manifest.hashes !== "object") {
    throw new Error("proof/artifacts.json is missing its hashes map.");
  }

  const failures: string[] = [];
  for (const file of trackedArtifacts) {
    const expected = manifest.hashes[file];
    if (!expected) {
      failures.push(`Missing digest in proof/artifacts.json: ${file}`);
      continue;
    }
    const fullPath = join(root, file);
    if (!(await Bun.file(fullPath).exists())) {
      failures.push(`Missing artifact on disk: ${file}`);
      continue;
    }
    const actual = await sha256File(fullPath);
    if (actual !== expected) {
      failures.push(`Digest mismatch for ${file}: expected ${expected}, got ${actual}`);
    }
  }
  for (const file of Object.keys(manifest.hashes)) {
    if (!(trackedArtifacts as readonly string[]).includes(file)) {
      failures.push(`Unexpected entry in proof/artifacts.json: ${file}`);
    }
  }

  if (failures.length > 0) {
    throw new Error(`Artifact integrity check failed:\n${failures.join("\n")}`);
  }
  console.log(`Verified ${trackedArtifacts.length} artifact digests in proof/artifacts.json.`);
}

async function sha256File(filePath: string): Promise<string> {
  return createHash("sha256").update(await readFile(filePath)).digest("hex");
}

async function fetchSource(name: string, repo: string, revision: string) {
  const directory = join(tools, name);
  const hasCargo = await Bun.file(join(directory, "Cargo.toml")).exists();
  const hasNargo = await Bun.file(join(directory, "Nargo.toml")).exists();
  if (hasCargo || hasNargo) {
    return;
  }
  await mkdir(directory, { recursive: true });
  const archive = join(tools, `${name}.tar.gz`);
  await run("curl", ["-fsSL", `https://codeload.github.com/${repo}/tar.gz/${revision}`, "-o", archive]);
  await run("tar", ["-xzf", archive, "-C", directory, "--strip-components=1"]);
}

async function run(command: string, args: string[], cwd = root) {
  const env: NodeJS.ProcessEnv = { ...process.env, RUSTC_WRAPPER: "", RUSTFLAGS: "" };
  if (args.includes("wasm32-unknown-unknown")) {
    delete env.RUSTFLAGS;
  }
  const child = Bun.spawn([command, ...args], {
    cwd,
    env,
    stdout: "inherit",
    stderr: "inherit",
  });
  if ((await child.exited) !== 0) {
    throw new Error(`${command} failed.`);
  }
}
