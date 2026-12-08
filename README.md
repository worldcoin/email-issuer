# Email credential issuer

This Rust axum service issues an email credential to a World ID account on staging. Google confirms the email address. The service checks a World ID ownership proof, signs a credential with a 24-hour expiry, and creates a public zero-knowledge proof that the Google token matches the credential.

The issuer does not serve wallet pages or verify application presentations.

## Run the issuer

```sh
bun install
bun run setup
cargo run --locked
```

`bun run setup` downloads pinned sources and builds the native ProveKit CLI, the shared proof runtime, the circuit keys, and the browser WASM bindings.

Place a Google OAuth client JSON file at `.private/google-client.json` (use a **Desktop app** client for a local loopback callback, or register the exact callback URL on a web client):

```text
http://localhost:4180/v1/google/callback
```

| Setting | Default |
|---|---|
| `PRIVATE_DIR` | `.private` |
| `ISSUER_KEY_FILE` | `$PRIVATE_DIR/issuer-key.json` |
| `GOOGLE_CLIENT_FILE` | `$PRIVATE_DIR/google-client.json` |
| `LOG_FORMAT` | plain text; `json` for one JSON object per line |
| `LISTEN_ADDR` | `127.0.0.1:4180` |
| `PUBLIC_URL` | `http://localhost:4180` |
| `OWNERSHIP_KEY` | `artifacts/ownership.pkv` |
| `ISSUANCE_PROVER` | `artifacts/issuance.pkp` |
| `ISSUANCE_VERIFIER` | `artifacts/issuance.pkv` |
| `WALLET_URL` | `http://localhost:4173/email-poc` |
| `PROVEKIT_CLI` | `proof/.tools/bin/provekit-cli` |
| `WORLD_ID_GATEWAY_URL` | `https://gateway.id-infra.worldcoin.dev/is-valid-root` |

## Issuer signing key

The issuer key is a JSON array of 32 random bytes. Anyone who holds it can sign credentials that verifiers accept, so treat it as a production secret.

With a loopback `PUBLIC_URL`, the issuer generates a local demo key at `ISSUER_KEY_FILE` if none exists. With an HTTPS `PUBLIC_URL`, the issuer refuses to start unless both `ISSUER_KEY_FILE` and `GOOGLE_CLIENT_FILE` exist. Create a key once with:

```sh
bun -e 'console.log(JSON.stringify([...crypto.getRandomValues(new Uint8Array(32))]))'
```

Rotating or losing this key invalidates every credential it signed, and the schema registration must change to the new public key.

## Wallet API

1. The wallet opens World ID and derives the blinded credential subject. It generates a random 32-byte enrollment secret and sends the subject, the secret's SHA-256 base64url digest, and the approved return URL to `POST /v1/enrollments`.
2. The service returns an enrollment ID and an authorization URL. The wallet keeps the ID and secret in its tab session.
3. The wallet submits the secret as a form field to `POST /v1/enrollments/{id}/authorize`. The service checks the wallet `Origin` header and secret, sets a path-scoped `HttpOnly` cookie, and redirects to Google.
4. Google returns to `GET /v1/google/callback`. The service checks the cookie, state, PKCE verifier, token signature, issuer, audience, authorized presenter, nonce, and token validity times. It redirects to the approved wallet URL with a status query parameter only.
5. The wallet checks `GET /v1/enrollments/{id}` and requests a binding challenge from `POST /v1/enrollments/{id}/challenge` using `Authorization: Bearer <secret>`.
6. The wallet creates a World ID ownership proof for the challenge and its blinded subject, then submits `{ subject, proof }` to `POST /v1/enrollments/{id}/credential` with the same bearer secret.
7. The service consumes the enrollment, verifies the ownership proof and staging registry root, generates and verifies the Google issuance proof, persists the public record, and returns the credential, private claim salts, public record, and commitment opening.

`GET /v1/issuer` returns the issuer public key, schema, environment, and Google client availability. `GET /health` checks liveness.

The email address, credential, and enrollment secret never appear in redirect URLs. Pending email evidence stays in memory for at most five minutes and is zeroized when dropped. Google authorization requests only `openid email` with online access. The issuer accepts verified Gmail addresses or verified addresses with a signed non-empty Workspace `hd` claim, preserving the local part and lowercasing the domain. See [Google's ID token verification rules](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token).

## Public issuance proof

The Google authorization nonce is the base64url encoding of SHA-256 over `world-id/email-issuance/v1`, a random 32-byte enrollment value, and the 32-byte World ID credential subject. Issuance requires a World ID ownership proof for that same subject.

The issuance circuit (`proof/issuance`) checks the RS256 signature against the public Google modulus, the issuer, audience, token validity window, nonce binding, `email_verified`, and Gmail or Workspace `hd` policy. It also checks the credential's email and domain commitments, verification timestamp, 24-hour expiry, subject, and BabyJubJub EdDSA signature. A random field opening hides the credential hash inside a Poseidon2 commitment.

`GET /v1/issuances/{id}` serves the persisted proof record (`proof`, public signing modulus, OAuth client ID, verification timestamp, issuer public key, and credential commitment). It contains no JWT, email address, World ID subject, claim salts, or commitment opening. Witness files are written to a temporary directory, zeroized in memory, and deleted after proving.

Before saving a credential, the wallet recomputes its commitment locally and asks the verifier to check the public issuance record against Google's signing keys.

The issuance circuit supports 2048-bit RSA keys with exponent 65537, decoded headers up to 256 bytes, decoded payloads up to 1024 bytes, and `aud` client IDs up to 119 bytes. The pinned `noir_json_parser` revision is patched during setup to use 16-bit literal offsets, constrained token reconstruction, compact JWT parser bounds (`JSON256b` / `JSON1kbJwt`), and zero-copy non-empty string checks (`assert_nonempty_string`). Both the JSON parser and issuance circuit still require a security audit before production deployment.

## Proofs and wallet storage

The presentation circuits (`proof/circuit` and `proof/live-circuit`) verify the credential signature, schema `65001`, issuer version `1`, expiry, policy `1`, claims, and binding to a fresh account commitment. A separate World ID ownership proof binds that fresh commitment to the verifier's request and a registered staging account.

Email addresses use printable ASCII up to 96 bytes. Domains use lowercase ASCII labels up to 63 bytes. Claim `0` commits to:

```text
UTF8("world-id/email/v1") || email_salt[32] || email_length_u32_be || UTF8(email)
```

Claim `1` uses `world-id/domain/v1` and an independent 32-byte salt. Claim `2` stores the verification timestamp (`u64`), claim `3` stores policy ID `1`, and claims `4..14` plus the associated-data commitment are zero. When full-address disclosure is disabled, public email output bytes and length must be zero.

## Demo verifier

With the issuer running:

```sh
bun run demo
```

The demo verifier listens on `127.0.0.1:4181`. At startup, it reads the issuer public key and Google client ID from `ISSUER_URL` and pins them for the process lifetime. A production relying party must pin trusted issuer keys and schema metadata independently.

The verifier accepts browser requests from `WALLET_ORIGIN` (default `http://localhost:4173`), issues single-use challenges at `POST /api/email-poc/request`, verifies presentation proofs at `POST /api/email-poc/verify`, and verifies public issuance records at `POST /api/email-poc/issuance/verify`.

## Web authenticator integration

> WIP. Will push to a `web-authenticator` branch/fork soon.

```sh
bun install
bun run poc
```

Open <http://localhost:4173/email-poc> to sign in with Google, bind a staging World ID, and test domain-only and full-email presentation proofs.

# Limitations

This prototype does not yet implement Microsoft Entra ID, DKIM, OPRF email uniqueness reservations, credential renewal, an independent acceptance log, private issuance-set inclusion proofs, TEE attestation, or early revocation.
