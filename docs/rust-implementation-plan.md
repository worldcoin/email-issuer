# Rust implementation plan for email credentials

Implementation source reviewed on 24 November 2026. Product directions updated on 27 November from Paolo's reply dated 25 November.

Confirmed directions and remaining decisions are marked below. The reply was supplied by Miguel in a screenshot.

The next milestone is issuer-gated, unique, renewable issuance through Google and Microsoft. World ID recovery is the agreed direction. The full proposal includes accepted issuance membership. Confirm its release timing after Paolo's comment about avoiding immediate custom circuit work.

This plan covers the Rust issuer, native proof tools, persistence, API contracts, and operations. Noir and wallet work appears where the Rust service needs that work. It does not prescribe the wallet UI or implement these changes.

## 1. Current implementation

| Part | Current behavior | Work still needed |
|---|---|---|
| HTTP service | One axum application with typed enrollment requests | Provider selection, durable operations, and native client contracts |
| Provider evidence | Google authorization code flow with state, PKCE, nonce, and JWT checks | Microsoft evidence and organization policy |
| Enrollment | Five-minute sessions in an in-memory HashMap | Restart behavior, retries, and deployment across replicas |
| World ID binding | Separate ownership proof and staging root check | Recoverable reservation owner binding and production trust configuration |
| Credential | Schema 65001, policy 1, issuer version 1, 24-hour expiry | One-year target, signed whitelist claim, renewal history, and production registration |
| Issuance proof | Google JWT, email commitments, subject nonce, signature, and credential commitment | Organization policy, uniqueness, and reservation changes |
| Publication | Public proof records written to files | Accepted log, receipts, authenticated checkpoints, and inclusion proofs |
| Wallet data | Credential in WalletKit; private email data in a separate encrypted local record | Supported backup, recovery, and multiple credentials |
| Proving | One in-process semaphore; native CLI; bounded queue and execution times | Durable jobs, worker leases, admission limits, and deployment measurements |

The service consumes an enrollment before ownership verification and proving finish. A failed proof or lost response requires a new sign-in. This is an implementation limit to resolve before durable reservations are added.

The current proof signs before it proves. The issuance circuit verifies that signature. A future acceptance flow must account for this order.

## 2. Confirmed directions and remaining decisions

Paolo endorsed the lifetime and recovery direction. He accepted multiple credentials in principle, with a WalletKit implementation caveat. He accepted issuer correlation for the initial release and asked for user disclosure. He chose issuer-level whitelist gating plus a signed claim. He permits an enclave to follow later.

| Decision | Direction | Status and remaining work |
|---|---|---|
| Issuance eligibility | Start with a whitelist check at the issuer; also encode eligibility in a signed claim | Confirmed direction. Define the exact claim meaning and policy reference. |
| Account coverage | Define accepted Google and Microsoft account classes | Open. Personal accounts, managed tenants, guests, aliases, and delegated accounts need explicit rules. |
| Lifetime | Use a one-year target | Paolo endorsed Tiago's direction. The current test lifetime is still 24 hours. |
| Recovery | Follow the existing World ID / Orb recovery flow | Confirmed direction. Define how owner binding and private credential data are recovered. |
| Renewal | Require fresh provider evidence and proof of the same World ID owner | Define the recoverable owner binding before storing reservations. |
| Reassignment | Permit a new owner only after previous credentials expire | This remains the proposal. Any earlier transfer needs a verifier-enforced revocation rule. |
| Canonicalization | Use one versioned rule for signed claims and uniqueness | Open. Decide aliases, local-part case, plus suffixes, dots, IDNs, and address limits. |
| Number of emails | Allow multiple credentials in principle | Product direction accepted. Check WalletKit selection, private data storage, and any explicit product limits. |
| Issuer correlation | The issuer may link a holder's email credentials in the first release | Accepted with user disclosure. Preserve public presentation privacy and minimize retained data. |
| Admission versus current status | Apply the whitelist before issuance and sign an eligibility claim | Open. Confirm whether the claim records an issuance-time snapshot and what removal from the list does. |
| Acceptance authority and timing | The full proposal uses accepted state and authenticated checkpoints | Confirm operator and design. Clarify whether the circuit comment changes the release timing of this work. |
| Trusted execution | An enclave is desirable and can be a subsequent improvement | Deferred. It is not an initial release dependency under Paolo's reply. |
| Database | Use one transactional SQL store; PostgreSQL is the proposed deployment store | Engineering decision. Confirm hosting before adding a driver and migrations. |

Allowed issuer correlation does not permit public linkage or disclosure of the raw World ID account index.

A one-year credential permits a former employee or graduate to keep proving the recorded email until expiry. Under the proposed reservation rule, a reassigned mailbox can also remain unavailable to its new owner for that period.

Confirm the owner binding with the World ID and wallet teams. A caller-selected commitment is insufficient. The proof must link that commitment to the World ID in the enrollment. Recovery must restore that ability without exposing the raw account index.

Keep separate values for credential lifetime, enrollment lifetime, token age, proving timeout, and acceptance deadline. The current five-minute enrollment window is not a credential lifetime.

## 3. Execution order

| Milestone | Deliverable | Dependencies | Completion condition |
|---|---|---|---|
| R0 | Confirm whitelist claim, owner binding, evidence rules, and remaining lifecycle choices | Product and protocol owners | Confirmed directions are recorded; each open decision has an owner |
| R0a | Issuer whitelist gate, signed claim, one-year policy, and multiple-email validation | R0 claim and credential format | Blocked addresses fail; issued credentials carry the claim; both proof modes and credential selection work |
| R1 | Durable issuance jobs and authenticated delivery | R0 owner and delivery contract | Restart and response-loss tests preserve state without duplicate issuance |
| R2 | Durable uniqueness with first issuance, renewal, and expiry | R1; OPRF and owner binding design | Two replicas cannot reserve the same active email for different World IDs |
| R3 | Microsoft evidence in Rust and the issuance proof | Evidence investigation can start during R0 | Approved account cases work; rejected cases fail in both Rust and Noir |
| R4 | Public policy and reservation proof; accepted state and receipts | R2 and R3; acceptance design | Accepted state rejects invalid or stale transitions and publishes authenticated checkpoints |
| R5 | Shared wallet contract, recovery support, and production schema | Contract work starts in R0 | Web and native wallets can store, recover, and renew the same credential relationship |
| R6 | Production deployment and operational checks | R1 through R5 under the confirmed release scope | Launch checks in section 15 pass |

R0a uses issuer-enforced eligibility. Its signed claim supports later issuance to addresses outside the list. Keep the current provider issuance proof. Update existing circuits for the claim layout and lifetime. A separate public whitelist-membership proof is a different work item.

R2 can first exercise the reservation rules under the Rust service's authority. That milestone does not satisfy the public acceptance requirement. R4 supplies the proof and state checks required by the agreed trust model.

Keep the existing service and shared runtime crate. Add modules when they have a distinct responsibility. A second provider needs a provider enum and typed evidence. It does not require a provider plugin framework or a new workspace layout.

## 4. R1: durable operations and delivery

### API changes

- Add a provider value to enrollment creation. Store it before redirecting to the provider.
- Bind the expected provider, OAuth client, approved return URL, subject, and policy version to the enrollment.
- Version the provider nonce. Commit to the subject, enrollment, schema, policy, deadline, and delivery key under that version.
- Define provider and OAuth client binding in the nonce format. Check the same encoding in Rust and Noir.
- Keep the bearer secret as a capability. Store its digest and compare it in constant time.
- Keep callback state, provider nonce, and PKCE verifier separate. Consume each authorization attempt once.
- Replace the remove-and-run claim path with a durable issuance operation.
- Define an idempotency key for a credential request. A repeat must return the existing operation or result.
- Return an authenticated pending result when proving outlasts the HTTP request. Polling must not expose private job state publicly.
- Return stable error codes for pending work, expired enrollment, ownership failure, duplicate ownership, rejected policy, and retryable infrastructure failures.
- Keep enrollment IDs, operation IDs, credential IDs, and public issuance IDs distinct in Rust request and storage types.
- Update the shared SDK and wallet adapter with the contract change. Deploy them together in staging. Add compatibility only for clients that require it.

### State machine

Use explicit transitions with database version checks. Suggested operation states are:

    evidence_ready -> ownership_verified -> proving -> proof_ready
        -> awaiting_acceptance -> accepted -> delivered

Failures before acceptance can cancel or expire the operation. A worker lease is temporary. It is not proof that an email reservation has expired. Accepted operations remain queryable for authenticated redelivery.

Do not make a database transaction wait for OAuth, an OPRF request, a proof process, or an acceptance RPC. Use short transactions and expected state versions.

### Private delivery

Choose how an accepted result survives a lost response before implementing job persistence. The preferred contract is a delivery bundle sealed to a wallet enrollment key. Bind that key to the authenticated enrollment and holder proof.

Persist the sealed private bundle before committing acceptance. Store the public proof and receipt separately. The private bundle contains the credential fields, salts, and commitment opening. The issuer does not receive the wallet's subject blinding factor.

Use an approved authenticated encryption format. Validate recipient keys and associated data. Do not add custom encryption primitives.

Raw provider tokens should remain short-lived private evidence. A service restart during proving can require fresh sign-in if its private witness was lost. Record this as an interrupted operation. Do not silently treat it as an accepted issuance.

Set a bounded retention period for sealed bundles. If a bundle is no longer available, allow fresh verification by the same recoverable owner. Email access alone must not transfer an active reservation.

### Completion checks

Test a duplicate request, client disconnect, worker crash, expired worker lease, and lost response after acceptance. Each test must yield one accepted operation and a recoverable result or an explicit recovery path.

## 5. R2: uniqueness and reservation rules

### Stable email identifier

Use the same canonical email bytes for the credential and the uniqueness input.

    U = OPRF_k(UTF8("world-id/email-uniqueness/v1") || canonical_email)

An OPRF lets the service obtain a stable value without disclosing the email to the OPRF evaluator. Confirm the approved World ID infrastructure and proof method before choosing a client implementation. [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497.html) describes reference schemes. It does not establish which scheme the World ID service supports.

Do not add a user salt, provider, World ID subject, enrollment ID, or expiry to this input. The same canonical address must produce the same value across providers and renewals.

Derive U from the evidence the issuer verified. Ignore a wallet-supplied replacement. Changing canonicalization can change U. Keep duplicate checks across active versions during migration. Isolate staging and production key namespaces.

The OPRF key must persist across restarts. Record its key ID. A new key creates new outputs, so rotation needs duplicate detection across the required key epochs. An opaque old output cannot be converted to a new output without the required evaluation evidence.

Restrict OPRF evaluation to authenticated issuance work. Apply quotas to limit email guessing. Keep U private in the public log and presentation proofs. Treat the stored value as sensitive data.

### Reservation data

Store at least these values for each canonical email identifier:

| Value | Purpose |
|---|---|
| U and its OPRF key ID | Stable lookup and migration scope |
| Owner commitment | Prove the active relationship belongs to this World ID |
| First issuance time | Preserve the relationship's genesis across renewal |
| Latest active expiry | Protect every credential already issued for this owner |
| State version | Reject stale updates |
| Canonicalization and policy versions | Apply the rule that produced the reservation |

Store temporary job leases separately from accepted reservation state. Include a reservation history that supports acceptance, audit, and recovery of accepted state.

### Allowed transitions

1. First issuance creates the relationship when no active owner exists.
2. Renewal requires fresh provider evidence and a proof of the same owner.
3. Renewal preserves the first issuance time. It sets active_until to the maximum of the old value and the new credential expiry.
4. A new owner can claim the email only after every old credential has expired.
5. A new owner starts a new relationship and a new first issuance time.
6. A pending job, account deletion, or failed proof must not shorten an accepted reservation.
7. Provider changes do not bypass an active reservation for the same canonical email.

### Concurrency

Use a unique key and a transaction to serialize changes to the same U. Handle the first-insert race as well as updates to an existing row. An in-process mutex or semaphore does not coordinate service replicas.

Check the expected reservation version again when acceptance commits. A proof created from an old state cannot authorize a later conflicting update. Retry deadlocks and serialization failures with bounded retries under the same operation ID.

If PostgreSQL is selected, use its documented [transaction and row-lock rules](https://www.postgresql.org/docs/current/explicit-locking.html). Do not rely on SELECT FOR UPDATE to lock a row that does not yet exist.

### Completion checks

Run concurrent first issuance from two World IDs and two service instances. Only one owner can succeed. Also test same-owner retries, renewal near expiry, another provider for the same address, and reassignment at the exact expiry boundary.

## 6. Credential lifetime and renewal

Change the policy in Rust and Noir together. The current Rust runtime and shared Noir claims library both fix the lifetime at 86400 seconds. The issuance circuit also requires genesis=verified_at.

- Record the actual evidence verification time in claim 2.
- Apply the approved maximum lifetime from that time, including queued jobs and retries.
- Preserve genesis during same-owner renewal. Prove it against the accepted relationship history.
- Start a new genesis for a new owner after expiry.
- Preserve issuer version, policy version, credential ID, and schema semantics explicitly.
- Keep old proof keys and policy rules available while old credentials remain valid.
- Regenerate the affected proof keys and native/WASM artifacts. Update and check the artifact manifest.

Changing a Rust timeout or environment variable cannot change the circuit's lifetime rule. Do not silently reuse a verifier key for changed constraints.

Default to a fresh interactive provider sign-in for renewal. Request identity scopes only. Decide early revocation separately. It needs a status or policy check that presentation verifiers enforce.

## 7. R3: Microsoft evidence and proof support

### Evidence investigation

Use controlled accounts for personal Microsoft, managed work/school, and guest cases. Inspect the signed claims without putting tokens or addresses in logs or fixtures. Build synthetic fixtures for tests.

Decide which signed evidence establishes email authority. Microsoft's email and preferred_username claims alone are insufficient for this policy. See the [Microsoft ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference). Evaluate tenant identity, account class, and signed domain evidence. The [optional xms_edov claim](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference) is a candidate to investigate. It is not an approved rule by itself.

An unsigned Graph response cannot be proved by a JWT-only circuit. If the policy needs that data, require signed evidence or approve the added trust boundary. Enable only account classes for which the approved evidence is sufficient.

Measure real header and payload lengths. The current circuit has a 256-byte decoded header and a 1024-byte decoded payload. Measure any needed increase before changing the parser or generating new keys.

### Rust implementation

- Add explicit Google and Microsoft provider variants to enrollment and evidence types.
- Keep common validated values such as canonical email, provider key reference, verification time, and policy version.
- Keep the original signed token private until the proof has been made.
- Bind the provider to state, callback, nonce, audience, and client configuration. Reject provider mixups.
- Validate token version, signature algorithm, issuer, tenant, audience, time claims, and nonce.
- Distinguish managed users, guests, and personal accounts under the approved policy.
- Resolve keys only from configured trusted discovery and JWKS locations. Ignore untrusted jku and x5u URLs.
- Scope the key cache by provider and issuer or tenant. A matching kid is not a complete trust decision.
- Bound key refreshes for unknown or rotated keys. Preserve the trusted key snapshot needed for historical proof verification.
- Give both providers the same reservation and delivery flow.

### Circuit work required by Rust

Reuse the signed JWT and credential commitment logic where it is identical. Keep provider-specific claim checks explicit. The public verifier must select an approved provider policy and proof key. A caller must not select a weaker rule.

Bind the verified Microsoft address and subject nonce to the same credential fields. Enforce the approved tenant and organization rule. Preserve the privacy of the address, provider token, and World ID subject.

Completion requires Rust validation, native proof generation, independent proof verification, reservation checks, and both presentation modes.

## 8. Organization policy

### Initial whitelist claim

Start by rejecting issuance when the approved whitelist rule fails. Also sign the eligibility result so later releases can issue broader credentials. At first, every issued credential will carry the approved eligible value.

Confirm whether the list applies to organizations, domains, or individual addresses. The reply fixes enforcement location, not list granularity.

For protected actions, require the signed eligibility value. Broader future issuance must not make every credential eligible by default.

The proposed meaning is an eligibility-at-issuance bit. Paolo's reply did not specify a bit, list ID, or list commitment. Confirm that meaning before fixing the encoding. Bind the applicable policy version or a stable policy-history reference as well.

The current claim 3 identifies the verification policy. Do not silently reinterpret that field. Claims 4 through 14 must currently be zero in both issuance and presentation circuits. Adding a nonzero eligibility claim therefore requires a versioned format, updated constraints, regenerated keys, and updated verification.

The direction to avoid immediate custom circuits needs a narrow interpretation here. Backend gating can avoid a new whitelist-membership circuit. Existing custom circuits still need the new claim and lifetime contract. Confirm whether Paolo intended any wider change to acceptance or presentation scope.

### Organization records

Define one policy record for each approved organization. Include accepted providers, tenant IDs, domains, aliases, and subdomain rules. Record a policy version and validity interval.

Domain suffix matching is insufficient. Prevent lookalike suffixes and unrelated tenants from claiming an approved domain. A guest in a tenant does not automatically establish membership in that organization.

Keep evidence acceptance separate from any waitlist lookup. If issuance is gated, require an approved policy result before acceptance. Bind the relevant policy version into the signed credential and proof.

Define who can change policy, how changes are authorized, and when they take effect. If removal must invalidate existing credentials, add the required verifier check and its privacy rules. Denying renewal alone does not revoke existing credentials.

## 9. R4: public proof, acceptance, and checkpoints

### Signature order

Retain sign-before-proof for the first implementation. It matches the current circuit. Keep the result private until acceptance succeeds. The credential becomes usable under the launch model only when a presentation proves accepted membership.

If the team requires acceptance before signing, change the proof to commit unsigned credential fields. Then sign those same fields after acceptance. Review and test this as a different circuit contract. Adding a receipt to the credential commitment would create a dependency on a receipt that does not exist yet. Keep the receipt outside the signed credential.

### Public assurance and state

The current circuit is stateless. It cannot determine that another credential has already reserved an email. Extend the design to bind the verified canonical email, OPRF evaluation, owner binding, organization policy, and proposed reservation operation.

Decide where World ID ownership is enforced in the public acceptance model. Today Rust checks a separate ownership proof. The issuance circuit only binds the provider nonce to the chosen subject. Claiming public ownership assurance needs an additional proof or an explicitly trusted acceptance check.

Review these two state designs before fixing the acceptance API:

| Design | Assurance and required work |
|---|---|
| Private reservation state checked by a trusted acceptance service | The service checks private U and owner data atomically. Checkpoints attest to its decision. Public provider proofs alone do not make its uniqueness decision trustless. |
| Private state transition proved against authenticated roots | The circuit proves an allowed change to hidden reservation data. The authority accepts only a transition from the current root. This needs a reviewed authenticated map, proof witnesses, root sequencing, and cost measurements. |

The specification's public proof of reservation correctness requires the second design or an explicitly approved equivalent. A sparse Merkle map is a candidate to evaluate. Do not add an unreviewed custom tree or assume proof recursion is available.

Approve a versioned proof input contract before extending the Rust witness builder. This is the proposed data map:

| Data | Visibility | Rust responsibility |
|---|---|---|
| Provider, trusted signing key, audience, schema, and policy version | Public identifiers or committed values under the approved format | Select approved values; never accept an arbitrary verification rule from a caller |
| Verification time, acceptance deadline, and credential commitment | Public | Check time rules and use the exact immutable planned credential |
| Organization policy root | Public; tenant, domain, and membership witness stay private | Supply the approved policy version and its witness |
| OPRF key reference | Public; email, U, and evaluation witness stay private | Use the approved key and prove evaluation for the verified email |
| Previous and next reservation roots | Public for the proved-state design | Commit only a transition from the current accepted root |
| Reservation records and map paths | Private | Supply old and new owner, genesis, expiry, and state witnesses |
| World ID ownership evidence | Defined by the approved ownership assurance design | Bind it to the same subject and enrollment; preserve account privacy |

Keep tenant details private unless the policy explicitly allows their disclosure. Do not publish a stable reservation identifier to simplify indexing.

Version the public issuance record and verifier-key registry with this contract. Preserve support for the current format during the agreed migration period.

A global state root can change while an expensive proof runs. Measure the cost of stale-state retries. Evaluate whether provider evidence and state transition proofs can be separated. Both proofs must bind the same credential and email.

### Rust acceptance work

- Verify the approved proof key, provider key, client audience, issuer key, policy version, and acceptance deadline.
- Check and commit the expected reservation state or root in one transaction.
- Append one accepted credential commitment under the same logical operation.
- Return a receipt that binds the commitment, log position, checkpoint, and policy version.
- Make repeated submissions idempotent. Reject conflicting submissions for the same operation.
- Publish signed checkpoints with monotonic sequence numbers and a defined freshness rule.
- Provide membership witnesses without requiring an app to learn the holder's stable issuance ID.
- Define log consistency checks, replica behavior, and recovery from a database restore.
- Retain historical provider keys and trust decisions. Current JWKS contents cannot validate every old issuance indefinitely.

The reservation update and accepted-log append must not diverge. If separate services or stores are used, use a durable intent and outbox with idempotent acceptance. Return success only after the accepted result is known.

### Presentation dependency

The holder must prove that the same private credential belongs to the accepted set. The verifier checks its authenticated checkpoint alongside the credential and World ID proofs. A wallet-side issuance check alone cannot enforce this for every presented credential.

Rust owns the acceptance client or service, durable state, receipt format, checkpoint publication, and witness API. Noir and verifier teams own the related proof changes. Agree on the boundary and test vectors together.

## 10. R5: web and native wallet contract

### Multiple credentials with one schema

The pinned WalletKit storage schema permits multiple credential records for one issuer schema. Its fetch function selects one non-expired record. The PoC also writes one private email record per wallet and environment. These are concrete selection and storage limits to fix.

Add a two-email test before changing the wallet integration. Save both credentials and their separate salts and openings. Select each credential by identity and requested domain. Prove both domains, reopen the wallet, and repeat the tests. Renewing one address must preserve the other address's data.

Check the standard proof-generation selection path with the wallet team as well. Supporting multiple stored rows does not establish that every SDK proof path can select the requested email.

Sources: [WalletKit storage schema](https://github.com/worldcoin/walletkit/blob/70ecb13ae7eec13b6ba73082cba851a6fbc5951d/crates/walletkit-core/src/storage/credential_vault/schema.rs) and [credential selection](https://github.com/worldcoin/walletkit/blob/70ecb13ae7eec13b6ba73082cba851a6fbc5951d/crates/walletkit-core/src/storage/credential_vault/mod.rs).

### Shared client contract

- Publish a provider-neutral enrollment, job, delivery, receipt, and error contract.
- Register each client and its exact approved return routes. Keep provider callbacks controlled by the issuer.
- Authenticate native polling and delivery with the enrollment capability or the approved client protocol. CORS is not authentication.
- Bind the wallet delivery key to the enrollment and owner proof.
- Return status in redirects. Keep tokens, addresses, credentials, and bearer capabilities out of redirect URLs.
- Keep private credential data in the wallet's supported credential storage and backup flow.
- Support recovery of the owner proof and claim data. Test recovery on another device or a fresh browser profile.
- Support the approved number of email credentials without overwriting an earlier record for the same schema.
- Confirm whether World ID recovery preserves the account identity used by reservations. Treat migration to another identity as a separate operation.

The existing wallet adapter exposes an OPRF-backed credential blinding-factor method. Evaluate that protocol path before adding another recovery secret. Its presence alone does not restore salts, private claim data, or an issuance opening.

Wallet screens and iOS/Android implementation belong to the wallet teams. The Rust service must supply stable contracts and recovery behavior for those clients.

## 11. Persistence and file ownership

These are logical records. Combine tables where the invariants permit it.

| Record | Stored values | Privacy and retention |
|---|---|---|
| Enrollment | Capability digest, provider, subject binding, state, deadlines, callback binding | Short-lived and private; sensitive evidence remains bounded |
| Issuance operation | Idempotency key, expected state version, immutable field commitments, state, worker lease | Private; accepted operations need durable retry history |
| Reservation | U, key ID, owner commitment, first issuance, active expiry, versions | Private; retain enough state to protect active credentials and recovery |
| Delivery | Wallet-sealed credential and private claim data | Private; authenticated retrieval and bounded retention |
| Public issuance | Proof, public inputs, commitment, trusted key reference, circuit/policy versions | Public and immutable after acceptance |
| Accepted log | Commitment, position, checkpoint, receipt, consistency data | Public according to the approved log design |
| Provider key history | Authenticated key snapshots and trust intervals | Public key material; protected provenance and update controls |
| Policy history | Approved organizations, tenants, domains, versions, effective times | Visibility and governance require a product decision |

Do not persist raw email or provider JWT in the reservation table. Avoid private payloads in job or error JSON. Encrypt required private operational data under a defined key policy.

Protect database backups and migrations. A restored snapshot must not permit duplicate reservations for credentials accepted after that snapshot. Reconcile against authenticated accepted history before issuing again.

## 12. Rust file map

| Current location | Planned change |
|---|---|
| src/config.rs | Database and trusted provider configuration; production schema; validated policy and artifact configuration |
| src/requests.rs | Provider, operation ID, delivery key, renewal request, typed operation results, and stable errors |
| src/server.rs | Shared database pool and worker lifecycle; readiness, limits, and shutdown |
| src/routes/enrollments.rs | Provider selection, idempotent issuance, authenticated polling and delivery |
| src/routes/google.rs | Preserve Google behavior; share only common callback checks |
| src/services/google.rs | Retain Google-specific evidence policy and key refresh behavior |
| New Microsoft service and route | Microsoft discovery, token validation, policy, and evidence construction |
| New provider types | Provider enum and evidence values; no general plugin framework |
| New policy module | Versioned organization and address rules |
| New reservation module and migrations | OPRF integration, owner binding, atomic transitions, history, and recovery |
| src/services/sessions.rs | Keep short-lived secrets bounded; connect session state to durable operation IDs |
| src/services/issuer.rs | Sign immutable planned fields, including preserved genesis and approved expiry |
| src/services/issuance.rs | Provider-specific proof input, durable job orchestration, publication, and acceptance handoff |
| src/services/ownership.rs | Approved World ID environments, roots, owner continuity, and recovery checks |
| src/services/provekit.rs | Bounded worker execution, cancellation, artifact selection, and safe errors |
| New acceptance module | Accepted state, receipts, checkpoints, witnesses, or a client to the agreed authority |
| proof/runtime/src | Shared canonicalization, credential construction, commitment encoding, and test vectors |
| proof/issuance and proof/email-claims | Microsoft, lifecycle, policy, and reservation constraints |
| proof/setup.ts and proof/artifacts.json | Reproducible builds, pinned sources, and new artifact digests |
| tests/ | API, state, provider, database concurrency, lifecycle, proof, and crash-recovery tests |

## 13. Proving, security, and operations

### Proof execution

- Keep admission limits separate from worker concurrency. Measure memory and latency before setting replica counts.
- Bound queued work and reject overload before retaining more provider evidence.
- Use durable job leases. Cancel or requeue interrupted work under the same operation ID.
- Check the acceptance deadline before committing work that waited in a queue.
- Use private temporary directories and restricted witness files. Remove witness files after success, failure, cancellation, and startup recovery.
- Keep prover stdout and stderr away from user errors and normal logs. They can include private witness data.
- Verify generated proofs independently before acceptance. Check artifacts at process startup and in CI.

### Authentication and privacy

- Keep the existing state, PKCE, nonce, bearer, body-size, URL, cookie, and origin checks.
- Apply request limits by client and holder. Add a coarse limit for unauthenticated enrollment without exposing an email lookup.
- Reject replay and provider mixup across enrollments, tenants, audiences, and clients.
- Redact callback codes, state, authorization headers, provider tokens, email addresses, U, and owner data from logs and traces.
- Expose only public metadata. Never return another owner's identifier in a duplicate-email error.
- Use protected storage for signing, OPRF, checkpoint, and encryption keys. Define backup and rotation procedures for each key class.
- Keep claim formats and domain separators versioned. Do not silently reinterpret an existing signed claim.
- Document what operators can read. Encryption at rest and a public proof do not establish an enclave guarantee.

### Deployment

- Register production Google and Microsoft OAuth applications and exact HTTPS callbacks. Keep client secrets in the issuer's protected configuration.
- Configure required tenant consent under the approved evidence policy. A desktop loopback client remains a local test setting.
- Package the Rust binary, native ProveKit CLI, and approved artifacts in one versioned release. Verify artifact digests before serving traffic.
- Set the working directory or asset paths explicitly. Supply trusted CA roots and private writable storage.
- Run without root privileges. Bound prover memory, CPU, process count, and temporary storage.
- Keep Bun in the SDK and test toolchain. The service runtime needs the Rust binary and native prover.
- Separate liveness from readiness. Readiness checks configuration, database migrations, artifacts, key access, and required dependencies.
- Drain accepted work and release worker leases during shutdown. Do not discard accepted results.
- Add bounded request, provider, OPRF, database, proof, and acceptance timeouts.
- Measure queue depth, oldest job age, proof duration, failed transitions, acceptance lag, and checkpoint freshness.
- Run more than one service replica in staging before launch. Exercise restart and database restore procedures.
- Keep staging keys and schema separate from production. Publish the production issuer, schema, policy, and verifier trust data through the approved registry.

An enclave is deferred under Paolo's reply. The later work includes attestation, protected key release, an enclave TLS endpoint, private witness storage, and rollback protection. Initial privacy wording must explain issuer access and permitted issuer correlation. A TEE does not replace public acceptance or reservation consistency.

## 14. Test matrix

| Area | Required cases |
|---|---|
| Enrollment | Provider mixup, callback replay, wrong origin, wrong capability, changed return URL, stale session, and cross-subject claim |
| Provider evidence | Wrong key, issuer, tenant, audience, nonce, or time; unknown kid; rotated key; disallowed account class |
| Microsoft | Personal, managed, and guest accounts; missing or untrusted address evidence; payload bounds; provider-specific issuer rules |
| Canonicalization | Local-part case, aliases, plus suffixes, dots, subdomains, IDNs, length bounds, and mismatched Rust/Noir behavior |
| Uniqueness | Two owners, two replicas, simultaneous insert, simultaneous renewal, provider change, retry, and stale state version |
| Lifecycle | Preserved genesis, updated verification time, maximum expiry, exact expiry boundary, reassignment, and overlapping valid versions |
| Job recovery | Crash at every durable transition; lost response; expired lease; duplicate acceptance; rollback; unavailable sealed delivery |
| Proof | Changed email, domain, subject, issuer, policy, OPRF evidence, reservation witness, signature, commitment, or public input |
| Acceptance | Invalid proof, untrusted key, stale root, forked or old checkpoint, duplicate append, and inconsistent reservation/log commit |
| Recovery | Lost local data, restored World ID, restored credential data, another device, and attempted transfer using only email access |
| Privacy | No secret in redirects, errors, logs, public records, process output, or retained temporary files |
| Compatibility | Old credential and proof keys remain usable for their validity period; new clients reject unsupported policy and circuit versions |

Use synthetic tokens for committed tests. Keep a separate documented manual check with real Google and Microsoft accounts. Run the shared Rust/Noir vectors through native proving and verification. Compilation and matching artifact hashes are separate checks.

Run the existing [repository checks](../README.md#checks) before each milestone. Add CI jobs for native Rust, the shared runtime, WASM, Noir constraints, and independent proof verification. Approve artifact hashes through the release process. Startup hash checks must use that approved manifest.

## 15. Completion gates

The next demonstration is complete when Google and Microsoft follow the same durable uniqueness rules. The same World ID can renew. A second World ID cannot claim the active address. Restart and response-loss tests preserve that result. Both presentation modes still work.

Before launch, confirm the remaining product rules and the acceptance release scope. The full trust-model release requires:

- The approved issuer whitelist gate, signed eligibility claim, one-year policy, multiple-credential behavior, and privacy disclosure.
- Approved provider evidence, normalization, reassignment, and recovery rules.
- Public policy and reservation assurance under the approved acceptance design.
- Authenticated checkpoints and private accepted membership in presentation verification.
- Production schema registration, independently trusted issuer keys, and historical key support.
- Web and native storage/recovery compatibility.
- Reviewed circuit constraints, provider policies, and state transition implementation.
- Tested concurrency, overload, restore, key rotation, and operational recovery.
- Accurate privacy claims. An enclave can follow as a subsequent improvement.

If the initial release precedes R4, obtain explicit agreement on that scope and describe its issuer-enforced guarantees. Paolo's reply does not settle that release boundary.

## 16. Review sources

- [Current circuit and diagram](issuance-circuit.md)
- [Meeting notes, 24 November 2026](https://chatgpt.com/space/page_5685ab68a6a08191902414ecca4f12d2)
- [Email Credential specification](https://app.notion.com/p/4168614bdf8c806db872d45f5ff1d261)
- [Prototype thread and review request](https://tfh.enterprise.slack.com/archives/C0CGTC1CHK7/p1795196176947909)
- [Microsoft ID token claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference)
- [Microsoft optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)
- [OPRF reference, RFC 9497](https://www.rfc-editor.org/rfc/rfc9497.html)
- [PostgreSQL locking](https://www.postgresql.org/docs/current/explicit-locking.html)

The Notion prototype status predates the current public issuance proof. Use the local source and circuit note for the current implementation. Paolo endorsed the lifetime and recovery direction in his 25 November reply. That reply, supplied in a screenshot on 27 November, also sets the whitelist, correlation, multiple-credential, and enclave directions above.
