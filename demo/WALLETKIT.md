# Google CLI with WalletKit staging

Use [WalletKit's public staging test account](https://github.com/worldcoin/walletkit/blob/aa824b458ac358891fdb130d0f8cf21d06275095/web/walletkit/tests/staging-ownership.spec.ts) to test both credential types. You do not need a personal World ID or a seed file. Anyone can use this shared identity. Never use it for production, personal email or credentials of value. The CLI verifies a locally signed credential, then discards it. It does not register an account, change the registry, or install a credential in World App.

## Prepare

1. On a Unix laptop, follow the [local setup](../README.md#local-development) for the proof tools, runtime and issuer. Start Docker and install curl 7.75 or newer. Use a local Docker daemon. Run from the repository root.
2. Build the separate helper. It pins published `walletkit-core` 0.34.1 and `world-id-proof` 0.30.0. No sibling checkout or separate ownership keys are needed. The first build needs access to crates.io unless the dependencies are cached. Use the default Cargo target directory.

   ```sh
   cargo build --locked --manifest-path demo/walletkit/Cargo.toml
   cargo test --locked --offline --manifest-path demo/walletkit/Cargo.toml
   ```

   The offline test loads the OPRF query material under `proof/.tools/world-id-protocol/circom` and checks that `proof/.tools/ownership.pkp` and `artifacts/ownership.pkv` have four public inputs and matching circuit hashes. It does not contact staging.

## Test before creating a Google app

Run `bun run flow:walletkit`. This command uses locally signed Google-shaped tokens and local JWKS. It asks the issuer to route two test addresses without specifying a preferred category. It checks the signed Work and School credentials and their schema IDs. It requires live staging services but no Google or AWS credentials.

## Test with a Google Desktop client

Follow the [Google setup](../README.md#test-google-workspace-sign-in-on-a-laptop). Replace the domain with the domain of a dedicated Workspace test account. Use `--hd` if the hosted domain differs, or `--category school` for school.

```sh
bun run flow:google -- --test-workspace --accept-deterministic-digest \
  --domain workspace.example --category work --walletkit-fixture
```

Open the displayed Google link only in the same laptop's browser. Do not share the link or capture terminal logs. The local issuer receives a deterministic email digest that can be guessed or linked across runs.

Both public fixture commands start a fresh DynamoDB Local container on loopback and stop it on exit. They ignore the deployment table and use temporary issuer keys. WalletKit's encrypted storage uses a temporary directory and a fresh database key.

The helper uses WalletKit's staging defaults to find the account and obtain each schema's blinding factor via the OPRF nodes. It calls `compute_credential_sub` for both slots and retains the factors in the native process. After the client checks the challenge context, `prove_credential_sub` uses the selected factor, subject, nonce and context. The SDK receives standard Base64 of WalletKit's CBOR bytes. The issuer verifies the normal ownership proof and checks the root at `https://gateway.id-infra.worldcoin.dev/is-valid-root`. There is no local root fallback.

To use your own registered staging test account instead, replace `--walletkit-fixture` with `--walletkit-staging /private/path/to/staging-test-seed`. This mode uses in-memory issuer state without Docker. WalletKit must be able to find the account by its management address. Use a private file outside the checkout (mode `0600` or `0400`) with 32 bytes as 64 hex digits without `0x`. Never export a personal key. Omit both options for a synthetic World ID and local registry.
