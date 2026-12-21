# World ID Email Issuer

Issues signed World ID 4.0 **Work ID** and **School ID** credentials backed by Google Workspace OIDC verification, WIP-103-001 ownership proofs, and public zero-knowledge issuance proofs.

For the authoritative architecture, claim layout, canonicalization policy, reservation lifecycle, and API specification, see the **[Email Credential specification on Notion](https://app.notion.com/p/4168614bdf8c806db872d45f5ff1d261)**.

## Repository layout

- `src/` — Rust/Axum issuer service (`email-issuer`)
- `proof/` — Noir circuits (`email-claims`, `issuance`, `circuit`, `live-circuit`), Rust/WASM runtime (`proof/runtime`), and artifact integrity manifest (`proof/artifacts.json`)
- `artifacts/` — Prepared ProveKit proving/verifying keys and deterministic test fixture
- `sdk/` — TypeScript client, credential decoding/unpacking helpers, and browser prover worker
- `demo/` — Local demo verifier service and policy tests
- `Dockerfile` — Multi-stage container image (`distroless/cc-debian12:nonroot`, verifies `proof/artifacts.json` at build time)

## Local development

Install dependencies and build the pinned proof toolchains, circuits, and runtime:

```sh
bun install
bun run setup
```

To rebuild only the Rust/WASM runtime and fixture after editing `proof/runtime`:

```sh
bun run setup:runtime
```

Verify committed circuit and key digests against `proof/artifacts.json`:

```sh
bun run check:artifacts
```

## Configuration

Copy `.env.example` to `.env` and fill in at least Google OAuth credentials (`GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`) and one domain allowlist source (`ALLOWLIST_PATH`, `ALLOWLIST_JSON`, or `ALLOWLIST_WORK` / `ALLOWLIST_SCHOOL` — mutually exclusive).

| Variable | Description | Default |
| --- | --- | --- |
| `ENVIRONMENT` | `staging` or `production` (production also requires HTTPS, S3 bucket, and non-empty allowlist) | `staging` |
| `LISTEN_ADDR` | Bind address | `127.0.0.1:4180` |
| `PUBLIC_URL` | Public origin (`https://` requires provisioned Google OAuth, signing, and uniqueness keys) | `http://localhost:4180` |
| `RETURN_URLS` | Comma-separated exact return URLs allowed on `POST /v1/enrollments` (HTTPS, loopback HTTP, or native URI schemes such as `worldid://email-callback`; `ENVIRONMENT=production` allows only HTTPS Universal Links / App Links) | `http://localhost:4173/email-poc` |
| `CORS_ORIGINS` | Additional browser origins permitted for CORS | *(derived from HTTP/HTTPS `RETURN_URLS`)* |
| `WORLD_ID_GATEWAY_URL` | World ID Registry root-freshness endpoint | `https://gateway.id-infra.worldcoin.dev/is-valid-root` |
| `ISSUER_SCHEMA_ID_WORK` | Work ID `issuer_schema_id` (decimal or `0x` hex) | `65001` |
| `ISSUER_SCHEMA_ID_SCHOOL` | School ID `issuer_schema_id` (decimal or `0x` hex) | `65002` |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Google OAuth 2.0 Web client credentials (redirect URI: `${PUBLIC_URL}/v1/google/callback`; required for HTTPS/production) | *(unset on loopback; `/ready` returns 503)* |
| `ISSUER_SECRET_SIGNING_KEY` | 32-byte hex EdDSA-BabyJubJub signing seed (required for HTTPS/production) | `.private/issuer-key.json` (loopback only) |
| `UNIQUENESS_KEY` | 32-byte hex HMAC key for staging uniqueness (placeholder until threshold OPRF nodes are provisioned; required for HTTPS/production) | `.private/uniqueness-key.json` (loopback only) |
| `ISSUANCE_S3_BUCKET` / `ISSUANCE_S3_PREFIX` | S3 bucket and optional key prefix for public issuance proofs (`AWS_ENDPOINT_URL` enables path-style overrides) | `.private/issuances` (staging only) |
| `ALLOWLIST_PATH` / `ALLOWLIST_JSON` / `ALLOWLIST_WORK` / `ALLOWLIST_SCHOOL` | Mutually exclusive sources for separate `work` and `school` allowlists (consumer `gmail.com` / `googlemail.com` are rejected) | *(empty; `/ready` returns 503)* |
| `PROVEKIT_CLI`, `OWNERSHIP_KEY`, `ISSUANCE_PROVER`, `ISSUANCE_VERIFIER` | Paths to `provekit-cli` and `.pkp`/`.pkv` artifacts | `proof/.tools/bin/provekit-cli`, `artifacts/*.pk{p,v}` |
| `LOG_FORMAT` | Log output format (`plain` or `json`; ANSI stripped off-TTY) | `plain` (`json` in container) |

## Sign-in callback code

The enrollment bearer does not prove that its holder completed Google sign-in: any browser can open the start link. After a successful sign-in, the issuer redirects to `returnUrl` with `provider=google&status=ready&category=<work|school>&callbackCode=<code>`. Failure and cancel redirects never include `callbackCode`.

The wallet must open the start link in its own auth session (`ASWebAuthenticationSession`, Custom Tabs, or a Universal Link / App Link), read `callbackCode` from the return URL, and send it with the bearer:

```http
POST /v1/enrollments/{id}/challenge
Authorization: Bearer <verifier>
Content-Type: application/json

{"callbackCode": "<code>"}
```

The issuer stores only a SHA-256 digest of the code and compares it in constant time. The code works only for its own enrollment, and only while that enrollment is `ready`, so a wallet can request a fresh challenge after a recoverable proof failure. A wrong or missing code returns `401 invalid_callback_code`. With the bearer alone, `GET /v1/enrollments/{id}` reports a `ready` enrollment as `{status, operation, expiresAt}` only, so it never reveals details of the signed-in email; the challenge response carries `category`, `categoryMask`, `organization`, and `issuerSchemaId`. In the TypeScript SDK, use `parseSignInCallback(returnUrl)` and `issuer.challenge(enrollment, callbackCode)`.

## Running

```sh
cargo run --locked
```

Docker:

```sh
docker build -t email-issuer .
docker run --rm -p 4180:4180 --env-file .env email-issuer
```

Health probes: `GET /alive` returns `200 ok`; `GET /ready` returns `200 {"status":"ready"}` when Google OAuth, the allowlist, proof artifacts, and the issuance proof store are ready.

## Verification

```sh
cargo test --manifest-path proof/runtime/Cargo.toml
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
bun run check:artifacts
bun run typecheck
bun run test
```
