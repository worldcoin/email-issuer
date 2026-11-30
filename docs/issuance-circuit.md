# Email credential issuance circuit

Current Google PoC. Source reviewed on 24 November 2026.

![Current Google issuance circuit](diagrams/issuance-circuit.svg)

[PNG for Slack](diagrams/issuance-circuit.png) | [SVG](diagrams/issuance-circuit.svg) | [Editable Mermaid source](diagrams/issuance-circuit.mmd)

## Caption to send with the diagram

This is the current Google issuance proof. It checks the Google token signature, accepted claims, and nonce binding to the credential's World ID subject. It then checks the email commitments, credential fields, issuer signature, and public credential commitment. The JWT, email, domain, and World ID subject stay private in this proof. Google key trust and a separate World ID ownership proof are checked outside this circuit. Organization policy, uniqueness, Microsoft evidence, and accepted issuance membership are planned work.

## What the proof establishes

There is a provider-signed token for the private email in this signed credential. The token's nonce binds the same credential subject. The public commitment binds the exact signed credential fields and the credential issuer key.

The public verifier must first trust the supplied Google key. A valid RSA signature under a caller-selected key does not establish Google authority.

The current Rust issuer sees the token and email. "Private" means hidden from readers of the public proof. The PoC does not run in an attested enclave.

## Public inputs

| Input | Encoding | Meaning |
|---|---|---|
| modulus | 256 bytes | RSA-2048 modulus used to verify the provider signature |
| client_id_hash | 32 bytes | SHA-256 of the accepted Google OAuth client ID |
| verified_at | u64 | Time at which the service verified the provider evidence |
| commitment | BN254 field element | Salted commitment to the signed credential fields and issuer key |
| issuer | Two field elements | Credential issuer's BabyJubJub public key |

These inputs occupy 292 field elements. The publication record also carries the client ID as text. The verifier hashes it and checks the public inputs.

Schema 65001, issuer version 1, policy 1, and the 24-hour lifetime are circuit constants. They are not selectable public inputs.

## Private witness

- Decoded JWT header and payload, with lengths.
- RSA signature and reduction witness.
- Issuer-generated enrollment nonce seed, which contains 32 random bytes.
- Credential subject, ID, first issuance time, expiry, 15 claims, and EdDSA signature.
- Independent 32-byte email and domain salts.
- Random field opening for the public credential commitment.

The credential signing key is not a circuit input. Rust signs the credential before it builds this witness.

## Constraints

1. Rebuild the exact signed JWT message from the bounded header and payload. Require RS256. Verify SHA-256 with RSA-2048 and exponent 65537.
2. Require an accepted Google issuer and the expected audience hash. If azp exists, require it to match the audience.
3. Require iat <= verified_at < exp. Token age at verified_at must be at most 300 seconds. If nbf exists, it must be at or before verified_at.
4. Require a nonempty provider sub and email_verified=true. The provider sub is distinct from the World ID credential subject.
5. Require a nonzero credential subject. Match the signed nonce to the hash of the domain tag, enrollment seed, and subject.
6. Validate and canonicalize the email. Preserve the local part and lowercase the domain. Require gmail.com or a nonempty signed hd claim.
7. Recompute the salted email and domain commitments. Match claims 0 and 1. Match claim 2 to verified_at and claim 3 to policy 1. Require claims 4 through 14 to be zero.
8. Require genesis=verified_at and expiry=verified_at+86400. Verify the issuer signature over the protocol credential hash. That hash uses schema 65001, issuer version 1, and zero associated-data commitment.
9. Recompute the public Poseidon2 commitment from the credential hash, issuer key, and private opening.

The nonce is computed as follows. The subject uses 32-byte big-endian encoding. Base64url has no padding.

    nonce = base64url(SHA256(
        UTF8("world-id/email-issuance/v1") || enrollment_seed || credential_subject
    ))

The enrollment seed is different from the wallet's bearer enrollment secret. The separate World ID ownership challenge has its own nonce and context.

## Service and verifier checks

The Rust issuer verifies the wallet's separate World ID ownership proof before it signs. That proof binds the subject to the issuer's fresh challenge. The service also checks the World ID staging root.

The issuance circuit does not verify that ownership proof. Its nonce constraint binds provider evidence to a subject. It does not independently prove control of that World ID.

The public verifier checks the Google modulus against trusted Google keys. It also checks the expected OAuth client ID, credential issuer key, public inputs, verification time, and ProveKit proof. The current demo pins the issuer key and client ID from issuer metadata at startup. A production verifier needs independently trusted configuration.

The current publication record is a proof record. It is not an acceptance receipt or proof of membership in an accepted issuance log.

## Current bounds and future work

Paolo endorsed a one-year target and issuer whitelist gating with a signed claim on 25 November. The diagram still describes the current 24-hour circuit. A new nonzero claim requires a format and constraint update because the current circuits require spare claims to be zero. His reply permits an enclave to follow later.

The circuit accepts decoded headers up to 256 bytes and payloads up to 1024 bytes. OAuth client IDs can contain at most 119 bytes. Email addresses can contain at most 96 printable ASCII bytes. Domains can contain at most 63 bytes.

The current hd rule checks for a nonempty claim. It does not check a TFH organization allowlist or a tenant-to-domain policy. Microsoft, OPRF correctness, reservation changes, renewal history, and log membership need additional constraints or explicitly trusted checks.

The domain stays private in this issuance proof. It becomes public in the separate domain presentation flow. Full email disclosure is optional in that presentation flow.

## Source

- [Noir issuance circuit](../proof/issuance/src/main.nr)
- [Shared claim constants and commitments](../proof/email-claims/src/lib.nr)
- [Rust issue route](../src/routes/enrollments.rs)
- [Rust proof generation and publication](../src/services/issuance.rs)
- [Separate World ID ownership check](../src/services/ownership.rs)
- [Demo public issuance verifier](../demo/issuance.ts)
- [Artifact hashes](../proof/artifacts.json)

The diagram describes the local source snapshot, including uncommitted files. Compare its source digest with the current file before reuse.

Issuance source SHA-256: 7524d8dab055d283ae21d53ae0b49c9664eaaeeb8d1bb2cf4ee72e836e0ca743

## Rebuild the diagram

Use Mermaid CLI 12.2.0. Run these commands from the repository root. The CLI needs a supported Chrome or Chromium installation.

    npx --yes @mermaid-js/mermaid-cli@12.2.0 \
      -i docs/diagrams/issuance-circuit.mmd \
      -o docs/diagrams/issuance-circuit.svg \
      -c docs/diagrams/mermaid-config.json --size 2000

    npx --yes @mermaid-js/mermaid-cli@12.2.0 \
      -i docs/diagrams/issuance-circuit.mmd \
      -o docs/diagrams/issuance-circuit.png \
      -c docs/diagrams/mermaid-config.json --size 2600

Use the CLI's Puppeteer configuration option when Chrome needs an explicit executable path.
