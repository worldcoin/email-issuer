# World ID Email Issuer

Issues signed World ID 4.0 **Work ID** and **School ID** credentials from Google Workspace sign-ins that the client proves on its own device. The issuer never receives the Google ID token, the email address, or the email salt. It receives a ProveKit proof of the token's email facts, a standard WIP-103-001 ownership proof, and signs a standard Credential V1.

> **Prototype.** Email uniqueness uses an issuer-held HMAC over a deterministic email digest. The issuer can confirm any guessed address with it. Use synthetic accounts only. The issuer refuses `ENVIRONMENT=production` until the threshold OPRF replaces it.

For the background design, see the **[Email Credential specification on Notion](https://app.notion.com/p/4168614bdf8c806db872d45f5ff1d261)**.

## Flow

The client proves the Google account once. The issuer chooses Work or School **after** it verifies the evidence. There is no public allowlist lookup. Unsupported accounts incur the cost of one proof.

1. `GET /v1/issuer` returns the deployment, issuer key, Google audience, schemas and limits. A wallet must check these against trusted configuration. Prepare both schema subjects for automatic routing.
2. For each subject, generate an independent random 32-byte opening. Compute the slot as `0x00` followed by the first 31 bytes of `SHA-256("world-id/email-slot/v1" ‖ schema_u64_be ‖ subject_32_be ‖ opening)`. Set an absent slot to 32 zero bytes. Never reuse an opening as the email salt.
3. Generate a separate random 32-byte secret `r`. Request a Google ID token with `nonce = base64url(SHA-256("world-id/email-nonce/v1" ‖ work_slot ‖ school_slot ‖ r))`. The client checks the token signature, nonce and claims before proving.
4. The [evidence circuit](proof/evidence/src/main.nr) verifies the RS256 signature, Google issuer, audience, presenter, account, email verification, timestamps and nonce. It binds the ordered public slots to the signed nonce. It derives the canonical email, domain, Workspace `hd`, salted commitment `c`, prototype digest and nonce replay tag. It does not select a schema or expose either subject.
5. `POST /v1/challenges {operation, preferredCategory?, evidence}` sends the ProveKit proof and its public inputs. The issuer checks its configured audience and the RSA modulus against trusted Google JWKS. It requires an unexpired token at most 300 seconds old and allows at most 60 seconds of future clock skew. It verifies the proof **before** checking the exact `(domain, hd)` pair against both lists.
6. The issuer returns `201 {challengeId, category, issuerSchemaId, organization?, operation, nonce, context, expiresAt}`. The challenge lasts at most 120 seconds and cannot outlive the evidence. Only the verified statement and challenge state remain on the issuer. The wallet checks the category, schema, operation and WIP-103 context. The context binds the deployment, operation, selected schema and digest of the entire evidence proof.
7. `POST /v1/credentials {challengeId, subject, opening, ownershipProof}` opens only the selected slot. Encode `subject` as a `0x`-prefixed field and `opening` as 64 lowercase hex digits without a prefix. The issuer consumes the challenge, checks the opening, verifies the standard WIP-103-001 proof and checks the registry root. It rechecks key trust, freshness and policy before signing.
8. The issuer signs Credential V1 with `claims = [c, verified_at, 1, 0 × 12]`. It releases the signature only after it atomically commits the replay tag and the `(U, schema)` reservation. The client verifies the response and returns the credential, canonical email and salt to the caller. The wallet must store and back up this record securely. The local demo does not persist it.

| Operation | Routing and reservation |
| --- | --- |
| `enroll` | One prepared match wins automatically. With two matches, specify `preferredCategory` (`work` or `school`). On `category_required`, call `issue` again with the same sign-in and choice. The SDK resubmits the same proof without proving again. No match returns `not_eligible`. A new enrollment after expiry requires a sign-in at or after expiry. |
| `renew` | Specify the existing category. Require the same active subject and later expiry. Keep genesis. |
| `reissue` | Specify the existing category. Require the same active subject. Keep genesis and expiry. Use a fresh commitment. |

Disclosure presentations (`proof/circuit`, `proof/live-circuit`) open the same `claims[0]` and are unchanged.

### Google key rotation

The issuer fetches Google's signing keys at startup. It caches them for at most five minutes and honors shorter HTTP freshness limits. Every 30 seconds it checks whether the cache is in its last minute and refreshes it if needed. An unknown key can trigger an earlier fetch after a 30-second cooldown. Each successful refresh replaces the entire set. A removed key can still pass until the next refresh or expiry. If Google is unavailable, the issuer can use still-fresh keys but never extends their expiry. After expiry, issuance requires a successful fetch.

## Repository layout

- `src/` — Rust/Axum issuer (`/v1/issuer`, `/v1/challenges`, `/v1/credentials`)
- `proof/evidence/` — the client-side Google email evidence circuit
- `proof/email-claims/`, `proof/circuit/`, `proof/live-circuit/` — commitment helpers and disclosure circuits
- `proof/runtime/` — shared Rust runtime: nonce, witness, statement layout, digests, credential checks (native and WASM)
- `sdk/client.ts` — client SDK: `EmailCredentialClient`, `EmailIssuer`, and the `GoogleTokenSource`, `WorldIdAuthenticator`, `EvidenceProver`, `EvidenceRuntime` interfaces
- `sdk/runtime.ts` — WASM runtime binding; `sdk/local.ts` — local ProveKit prover, synthetic World ID authenticator, synthetic Google
- `demo/local-flow.ts` — runnable end-to-end flow; `demo/server.ts` — demo disclosure verifier
- `artifacts/` — prepared ProveKit keys (`evidence.pk{p,v}`, `email.*`, `live-email.*`, `ownership.pkv`) and the presentation fixture

## Local development

```sh
export PATH=$HOME/.bun/bin:$HOME/.cargo/bin:$PATH
bun install
bun run setup            # pinned tools, all circuit keys, runtime, WASM
cargo build --locked --bin email-issuer  # the local harness starts Cargo offline
bun run check:artifacts  # digests in proof/artifacts.json
```

`bun run setup` also writes `proof/.tools/ownership.pkp`, which the synthetic authenticator needs to make real ownership proofs.

### Run the whole flow locally

```sh
bun run flow                                   # School-only account, one run
bun run flow -- --email nurse@hospital.example --prefer school
bun run flow -- --runs 10                      # prover wall time and peak RSS
```

The script starts the real issuer binary with a synthetic Google JWKS and a stand-in World ID gateway that accepts only the synthetic registry root. Every proof is real.

### Test Google Workspace sign-in on a laptop

Use a dedicated Workspace test account, never a personal address. The prototype sends a guessable digest to the local issuer. A consumer Gmail account has no qualifying `hd` claim. This test uses Google's actual sign-in and public keys, but the World ID, registry and issuer signing key are local fixtures.

**Web application client:** In [Google Cloud](https://console.cloud.google.com/auth/clients), authorize the JavaScript origin `http://localhost:4173`. Set `GOOGLE_WEB_CLIENT_ID` to the bare client ID, without a URL scheme or trailing slash. No client secret or redirect URI is needed. Run the following command on the same computer as your browser, replacing `test.example` with the test domain:

```sh
bun run flow:google -- --web --test-workspace --accept-deterministic-digest \
  --domain test.example --category work
```

Open `http://localhost:4173` when prompted. The Google popup returns the signed token to JavaScript. The page sends it once to the native client on loopback for verification and proving. Do not expose this port or forward it to a remote machine. The separate issuer receives the proof, not the token. Add `--walletkit-fixture` after the [WalletKit setup](demo/WALLETKIT.md) to use the shared staging World ID and DynamoDB Local.

**Desktop app client:** Use the code flow below instead of `--web`.

1. In [Google Cloud](https://console.cloud.google.com/auth/clients), configure the OAuth audience and permit your test user. Create a **Desktop app** OAuth client. A web client with the old issuer callback is not interchangeable. The Workspace administrator may need to allow the client.
2. Set `GOOGLE_DESKTOP_CLIENT_ID` in the client shell. If Google issued a Desktop client secret, supply `GOOGLE_DESKTOP_CLIENT_SECRET` through the local secret manager. Do not put either value in the issuer configuration file. Never share a token, authorization link, callback URL or client secret.
3. Run the command below on the same machine as the system browser. Replace `test.example` with the test domain. Use `--hd` for a different Workspace hosted domain. `--category` configures the local allowlist, not the credential the issuer must sign.

```sh
bun run flow:google -- --test-workspace --accept-deterministic-digest \
  --domain test.example --category work
```

Open the printed URL within three minutes. Google returns an authorization code to a random loopback port on `127.0.0.1`. The client checks `state` and uses S256 PKCE to redeem the code directly at Google. The issuer listens separately on port 4198 by default. It gets no OAuth code or token. Both sides resolve Google keys independently. A successful run prints the category only after checking the signed credential. The test discards local state on exit.

To check the issuer's public key lookup without an account, run `cargo test --locked --lib live_google_keys -- --ignored`. This checks a current modulus and an untrusted one. It does not exercise sign-in. The circuit currently accepts RSA-2048, a decoded header up to 256 bytes, a decoded payload up to 1,024 bytes and a single audience up to 119 bytes.

### Test the same CLI with WalletKit staging

Follow the [WalletKit staging guide](demo/WALLETKIT.md) to build the helper. Run `bun run flow:walletkit` to test Work and School with WalletKit's public staging account, the live staging registry, DynamoDB Local and simulated Google tokens. To use real Google sign-in, add `--walletkit-fixture` to the Google command above. Use a dedicated Workspace test account only. The local issuer uses a test signing key. The CLI verifies the signed credential locally and does not install it in World App.

WalletKit uses the existing World ID OPRF service to derive a subject blinder for each schema. This is separate from email uniqueness. The prototype still sends the guessable email digest to the issuer.

## Durable state and replay protection

Provision one DynamoDB table per deployment in a single writer region. Use `pk` (String) as the partition key, no sort key, and `expiresAt` (Number, Unix seconds) for TTL. Enable encryption and restrict table access to the issuer. Allow `GetItem`, `PutItem` and `DeleteItem`, including transactional puts. The service does not create tables. Startup and `/ready` check read access. Storage errors fail closed.

All replicas must use the same table, region, keys, deployment origin, schemas, Google client and policy. Synchronize their clocks. Changing the uniqueness key without migrating active reservations breaks uniqueness. Do not run concurrent writers against independent regions or restore a stale snapshot into service.

| Record | Rule |
| --- | --- |
| `challenge#<id>` | Store the verified facts, keyed uniqueness handle and WIP-103 challenge. Clear the guessable digest first. A conditional delete returns the unexpired challenge to one request. Failed ownership checks also consume it. |
| `replay#<tag>` | The proof binds this tag to the Google nonce. A fresh proof of the same token produces the same tag. A conditional put allows only one successful issuance across Work and School while the evidence is valid. |
| `reservation#<schema>#<U>` | Store the selected subject, genesis time, expiry and a random revision. A strongly consistent read determines the allowed transition. A transaction checks the revision or absence and writes the reservation and replay tag together. |

TTL deletion is asynchronous. The issuer enforces deadlines itself. Keep expired reservations through the evidence freshness window plus clock skew so a sign-in before expiry cannot transfer an address after expiry. A database reader can link organizations in pending challenges to keyed handles. Treat the table, backups and streams as sensitive. Do not log request bodies.

The issuer does not store the signed response. If the response is lost after commit, sign in again and use `reissue` with the same subject. Do not retry a spent challenge. The loopback demos use temporary keys and memory only. They cannot recover lost credentials.

To run the storage contract test against disposable DynamoDB Local, start `docker run --rm -p 127.0.0.1:8000:8000 amazon/dynamodb-local:3.3.2 -jar DynamoDBLocal.jar -inMemory -sharedDb`. In a second shell, run `DYNAMODB_LOCAL_PORT=8000 cargo test --locked --test state dynamodb_replica -- --ignored`. The test creates and removes a random local table. It never uses your AWS account.

## Configuration

| Variable | Description | Default |
| --- | --- | --- |
| `ENVIRONMENT` | `staging` only; `production` is refused while uniqueness is the prototype HMAC | `staging` |
| `LISTEN_ADDR` | Bind address | `127.0.0.1:4180` |
| `PUBLIC_URL` | Public origin; also the `deployment` in every WIP-103 context. `https://` requires provisioned keys and `GOOGLE_CLIENT_ID` | `http://localhost:4180` |
| `CORS_ORIGINS` | Browser origins of web clients | *(none)* |
| `WORLD_ID_GATEWAY_URL` | World ID Registry root-freshness endpoint | `https://gateway.id-infra.worldcoin.dev/is-valid-root` |
| `ISSUER_SCHEMA_ID_WORK` / `ISSUER_SCHEMA_ID_SCHOOL` | Distinct schema IDs (decimal or `0x` hex) | `65001` / `65002` |
| `GOOGLE_CLIENT_ID` | Google OAuth client ID that tokens must name as `aud` (≤ 119 bytes). No issuer-side client secret | *(unset; `/ready` returns 503)* |
| `GOOGLE_JWKS_URL` | Trusted Google signing keys (HTTPS or loopback HTTP) | `https://www.googleapis.com/oauth2/v3/certs` |
| `ISSUER_SECRET_SIGNING_KEY` | 32-byte hex EdDSA-BabyJubJub signing seed | `.private/issuer-key.json` (loopback only) |
| `UNIQUENESS_KEY` | 32-byte hex key of the **prototype** uniqueness HMAC | `.private/uniqueness-key.json` (loopback only) |
| `DYNAMODB_TABLE` | Required for HTTPS or a non-loopback listener. Set `AWS_REGION` and provision both keys when using DynamoDB. Use the workload IAM role. | In memory for loopback HTTP only |
| `ALLOWLIST_PATH` / `ALLOWLIST_JSON` / `ALLOWLIST_WORK` / `ALLOWLIST_SCHOOL` | Mutually exclusive sources for the separate Work and School lists. An entry without `hd` matches only `hd == domain`; list alias `hd` values explicitly | *(empty; `/ready` returns 503)* |
| `PROVEKIT_CLI`, `OWNERSHIP_KEY`, `EVIDENCE_VERIFIER` | `provekit-cli` and verifier keys | `proof/.tools/bin/provekit-cli`, `artifacts/ownership.pkv`, `artifacts/evidence.pkv` |
| `LOG_FORMAT` | `plain` or `json` | `plain` (`json` in container) |

## Errors

Application errors use `{error, message, retryable}`. HTTP body and JSON decoding errors can use the framework response instead. 400 is malformed input, 413 an oversized proof, 422 failed evidence, ownership or policy, 409 a uniqueness or replay conflict, 410 an unknown, used or expired challenge, 429 too many pending challenges, and 503 an unavailable dependency. A redemption attempt spends its challenge even if the opening or ownership check fails. The SDK requires a fresh sign-in after a failed redemption.

## Prototype limits

- **Uniqueness is not private.** `U = HMAC(UNIQUENESS_KEY, u)` and `u` is a public input. Anyone who sees a request can test a guessed address. Replace with the threshold OPRF before real accounts.
- **Resource limits are local.** Evidence verification concurrency is bounded per replica. Only the memory backend caps pending challenges. Add admission limits before exposing proof verification publicly.
- **Release gates.** Test live WalletKit subjects, ownership, registry roots, issuer key pinning, recovery and encrypted storage. Review the circuit and client independently. Test the target AWS deployment and lost-response recovery before accepting real users.
- **Browser proving is not wired.** `sdk/runtime.ts` builds witnesses and checks results in WASM; `ProveKitCliProver` proves natively. A browser `EvidenceProver` on `EmailProver` (as in `sdk/prover.worker.ts`) still needs the Noir witness execution step and device measurements.

## Verification

```sh
cargo test --manifest-path proof/runtime/Cargo.toml
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
bun run check:artifacts
bun run typecheck
bun run test
```

`tests/client.test.ts` runs the client SDK against the real issuer binary with real proofs: School-only, Work-only, dual-list choice, unsupported organizations, uniqueness and reissue, a race between two World IDs, tampered statements, foreign ownership, unknown roots, replay, untrusted Google keys, stale sign-ins and client-side token checks. `tests/evidence.test.ts` checks that tampered witnesses fail the circuit's constraints.
