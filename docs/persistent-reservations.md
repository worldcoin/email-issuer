# Durable email reservations

A reservation is the issuer's private record of which World ID owns the right
to renew or recover a credential for a verified email in one category. It blocks
a second owner while that credential is valid. Work ID and School ID have
independent reservations under the [Email Credential lifecycle](https://app.notion.com/p/4168614bdf8c806db872d45f5ff1d261).

Use a **private, single-region DynamoDB table per environment**. Store one item per
`(U, issuer_schema_id)`. Acquire a short lease before signing, publish the proof,
then conditionally commit ownership before making the credential available to the
Authenticator. Every issuer process must use the same table and uniqueness key
within an environment.

Two decisions are needed before rollout. Confirm that asynchronous physical
deletion meets the retention policy and establish which previously issued
credentials must remain protected through cutover. If the policy requires a
bounded purge interval, prefer PostgreSQL with an indexed cleanup job.

## What changes

Before this change [AppState](../src/server.rs) created a fresh reservation map on every
start. Losing the map lets a different World ID enroll an email while the first
credential is still valid. The original owner also loses renewal and recovery.
Two processes can independently grant the same reservation.

[Reservations](../src/services/reservations.rs) already models pending leases,
rollback and schema isolation. The persistent store also changes two behaviors.

- [The enrollment handler](../src/routes/enrollments.rs) now separates the Google
  verification timestamp used for credential dates from the current time
  used to acquire a lease.
- A mismatched lease fails the issuance job. Only a confirmed commit allows
  the worker to call `complete_issuance`.

Keep OAuth sessions, challenges, private evidence, proving jobs and completed
responses in memory. A restart can still require a fresh sign-in. Keep
[stage](../deploy/stage/world-id-issuers-stage-eu-central-1/values-email-issuer.yaml)
at one replica until session routing or storage is solved separately. This design
does not add public proof of uniqueness, an acceptance service or a threshold OPRF.

## Storage options

An uncontended issuance needs one exact-key read, a lease write and a commit
write. Storage grows with live reservations and the deletion backlog. Polling
does not touch the table. The service already uses the AWS SDK and pod identity
for S3. On-demand capacity avoids sizing a cluster before we have traffic data.

| Option | How it enforces ownership | Operational tradeoff |
| --- | --- | --- |
| **DynamoDB on demand** | [Strong base-table reads](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/HowItWorks.ReadConsistency.html) and [conditional item writes](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Expressions.ConditionExpressions.html) | One table, no connection pool, no scans. Adds a service dependency, client clock checks and delayed deletion. Best fit if retention permits. |
| **Managed PostgreSQL** | Composite primary key, conflict-safe insert for a missing row, [row lock](https://www.postgresql.org/docs/current/explicit-locking.html) for updates, database clock and short transactions | Strong alternative if a managed database is already available or prompt deletion matters. Requires migrations, pooling and scheduled deletion. Never hold a transaction through proving. |
| **Private S3 bucket** | [Conditional creates and ETag replacements](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) with a fresh revision per write | Reuses the client. Per-record expiry, cleanup and safe retries require more application logic. Object keys can expose identifiers in diagnostics. Keep the public issuance bucket separate. |
| **SQLite on a persistent volume** | Unique key and short local write transactions | Simple on a single host. Couples recovery to volume attachment, backups and exclusive ownership during pod replacement. Poor fit for independent writers. |
| **Redis/Valkey** | Atomic script comparing the lease and owner | Eviction or failover that loses an acknowledged write would free a live address. Requires stronger durability and recovery guarantees than a cache. |

## Private data model

Use the existing canonical email and `EmailUniqueness::evaluate` unchanged.
Today `U` is a domain-separated HMAC-SHA256 under `UNIQUENESS_KEY`. Work and
School may hold independent reservations for the same `U`. The table can
therefore link those records. Treat both `U` and `sub` as sensitive.

| Attribute | DynamoDB representation and invariant |
| --- | --- |
| `u`, `issuer_schema_id` | Binary partition key (32 bytes) and Number sort key (nonzero u64). |
| `format_version`, `key_id` | Record format number and non-secret identifier for the derivation scheme and key epoch. Neither changes the lookup key. |
| `revision` | Fresh random 32 bytes per transition. For a pending item this is the lease ID. Never reuse an earlier revision, including on rollback. |
| `active` | Optional map of `sub` (32 bytes, big-endian), `genesis_issued_at`, `active_until` and `policy_version`. Retain the committed value throughout renewal or reissue. |
| `pending` | Optional map of `lease_until` and `next` (same shape as `active`). The proposal grants no ownership until committed. |
| `purge_at` | Number, Unix seconds. Maximum of committed `active_until` and `lease_until` when present. Exclude the proposed credential expiry so a crashed first enrollment leaves only a short lease. |

At least one of `active` and `pending` must exist. Validate all fields, supported
versions, nonzero subjects, timestamp ranges, equal owners when both maps exist
and the derived TTL. Fail closed on malformed or incompatible records. Use
checked integer arithmetic and constant-time subject comparisons. Never persist
plaintext email, provider data, enrollment secrets, openings or signed credentials
in this table. Redact store types, including `ReservationLease`, from debug output.

**Expiry and retention.** At `now >= deadline` ignore expired state even if the
item is still present. Normalize on each lookup and replace obsolete state on
the next successful write. A pending renewal that times out leaves the prior
active owner protected until its original expiry. Its proposal may remain stored
alongside that owner until the next write or purge. Enable [DynamoDB TTL](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/TTL.html)
on `purge_at`. Deletion typically takes days and has no hard deadline. Document
and approve that delay and the separate backup retention window before using
real data. No full-table cleanup loop.

## Transition contract

Both stores use the same Rust lifecycle function in `src/services/reservations.rs`.
The asynchronous `begin`, `commit` and `rollback` operations can all fail.
Only the local variant uses a mutex and 30-second pruning. Session guards
must be dropped before awaiting the reservation store.

### Acquire

After successful provider, ownership and root checks, compute `U`. Use trusted
issuer UTC seconds for `now` at each attempt and provider verification time
`v = snapshot.verified_at` for credential dates. Synchronize UTC before starting the process. A divergence above five seconds
between wall clock and monotonic elapsed time blocks reservation changes.
This check cannot detect a host already out of sync at startup. Set
`candidate_expiry = v + 31_536_000`.
Reject future verification times or already expired proposals.

Strongly read the item. Evaluate these rules in order against live state.

| State | Operation | Result |
| --- | --- | --- |
| Pending for this subject | Any | Retryable 409 `issuance_in_progress` |
| Pending or active for another subject | Any | 409 `email_already_claimed` |
| No reservation | Enroll | Propose genesis `v` and `candidate_expiry` |
| No reservation | Renew or reissue | 404 `reservation_not_found` |
| Active for this subject | Enroll | 409 `email_already_enrolled` |
| Active for this subject | Renew | Preserve genesis and use `candidate_expiry` |
| Active for this subject | Reissue | Preserve both genesis and original expiry |

For renew and reissue reject stale evidence if `v < genesis` or
`candidate_expiry < active_until`. Return a retryable 409 `stale_verification` requiring
fresh sign-in. This prevents out-of-order proofs from shortening a reservation
or violating the [issuance circuit's lifetime bounds](../proof/issuance/src/main.nr).
Use the policy version applied to the new credential.

Write the proposal and any live prior owner together with a fresh lease ID.
Set `lease_until = now + 600` seconds, capped at the prior expiry for renew and
reissue so a pending job cannot block reassignment after that credential expires.
Use conditional `PutItem` with `attribute_not_exists(u)` for a missing item or
`revision = :observed` for an existing item, even if logically expired. If
another writer or TTL deletion won, reread and recompute. Return the lease and
exact signing dates only after confirming the write. Only then enter processing
and return the existing `202` response.

### Finish

1. Sign, prove, self-verify and store the content-addressed public record as
   [today](../src/services/issuance.rs). Keep the signed credential private.
2. Commit with one conditional replacement. Require `revision = :lease_id`,
   `pending.lease_until > :now` and `pending.next.active_until > :now`.
   Promote the exact proposal to `active`, remove `pending`, recompute TTL and
   assign a fresh commit revision. Sample time immediately before sending.
   DynamoDB compares a supplied timestamp. A request can arrive late, but
   revision matching always fences a worker whose lease has been replaced.
3. Only call `complete_issuance` after confirming this commit and checking that
   the credential and lease are still in time. A late commit can reserve the
   address without delivery. The same owner can recover via reissue. Never undo
   an acknowledged commit to compensate for a lost session or response.

On failure to enter processing, sign, prove, verify or publish, roll back only
if `revision = :lease_id` and `attribute_exists(pending)`. Carry the prior
record in the private lease handle. Restore a live prior owner with a **new**
revision or conditionally delete the item if none remains. A stale rollback
leaves the winner untouched. If rollback fails, report it and let the lease
expire. Never use an unconditional write or delete.

| Failure boundary | Recovery |
| --- | --- |
| Store unavailable before acceptance | Call `cancel_verification`. Return retryable 503 `reservation_unavailable`. Retry requires a new ownership challenge. Never fall back to memory. |
| Crash after acquiring the lease | No automatic job replay. After lease expiry a fresh enrollment flow can reclaim the slot or use the prior active reservation. |
| S3 succeeds but commit loses the lease | Mark the session failed with retryable `reservation_lease_lost`. Never deliver. An unreferenced public proof may remain. Proof publication alone does not establish ownership. |
| Write times out or response is lost | Strongly reread. Confirm only the exact attempted revision and expected state. A matching subject alone is insufficient. If still uncertain, withhold delivery, report `reservation_unavailable` and avoid compensating writes. A later sign-in may find an active reservation. |
| Commit succeeds but process exits before polling | The reservation survives. Sign in again and reissue with the same subject. Other subjects remain blocked. |

After `202`, surface errors through the existing failed poll result. For a known
commit conflict, distinguish an already confirmed commit from a replaced lease.
Never acquire a replacement lease on behalf of an old worker.

Each DynamoDB operation has a two-second total deadline. Limit writes to one
second to allow time for read-back. SDK retries are disabled. Retry acquisition
once with jitter after a definitive conflict, using a fresh read and lease ID.
Limit each process to 32 simultaneous store operations and shed excess load
with retryable 503.
The [proof phases](../src/services/issuance.rs) alone allow 360 seconds, equal to
the minimum [processing lifetime](../src/services/sessions.rs) and longer than
the [SDK polling default](../sdk/client.ts) of 330 seconds. Limit signing through
proof upload to 310 seconds or the remaining lease minus two seconds, whichever
is shorter. This leaves time for the commit and polling.

## Table setup

The reservation table uses `u` (Binary HASH) and `issuer_schema_id` (Number RANGE).
Enable TTL on `purge_at`. Before first startup, provision one control item with
exactly these attributes and no TTL. The service never creates this item.

| Attribute | Type | Value |
| --- | --- | --- |
| `u` | Binary | 32 zero bytes |
| `issuer_schema_id` | Number | 0 |
| `format_version` | Number | 1 |
| `key_id` | String | `hmac-sha256-v1` |
| `environment` | String | `staging` or `production` |
| `work_schema_id`, `school_schema_id` | Number | Configured Work and School IDs |
| `key_check` | Binary | HMAC-SHA256 of the exact ASCII string `WORLD-ID/EMAIL/RESERVATIONS/CHECK/v1` under the decoded 32-byte uniqueness key, with no trailing newline or NUL |

Derive the check value only in the private provisioning workflow. Use a
conditional create and verify existing values on subsequent runs. Never
overwrite this item to make a failed startup pass. HTTPS deployments use
the SDK's regional DynamoDB endpoint. For a loopback demo with a matching
table, set `AWS_ENDPOINT_URL_DYNAMODB`, `AWS_REGION`, `RESERVATIONS_TABLE` and
the corresponding `UNIQUENESS_KEY`.

## Provisioning and rollout

1. **Prepare the store.** Use infrastructure as code to provision a private,
   encrypted table, TTL, deletion protection and [point-in-time recovery](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/Point-in-time-recovery.html).
   Restrict the existing pod role to `GetItem`, `PutItem` and `DeleteItem` on
   this table and required key permissions. Use TLS and the SDK credential
   chain. Keep backup and restore permissions separate.
2. **Pin the namespace.** Provision the control item described above.
   Do not rotate the key or change canonicalization in this rollout.
   Changing the key changes `U` and bypasses old lookups. A future OPRF or key
   migration must check every live epoch and coordinate writes atomically until
   old reservations expire. Key IDs alone cannot bridge epochs.
3. **Configure stage first.** Propose `RESERVATIONS_TABLE` via an owner-verified
   `configMapKeyRef`. Reuse the current `UNIQUENESS_KEY` `secretKeyRef` and
   pod identity. Require the store for HTTPS and production. Allow memory only
   for loopback development and tests. Fail startup on absent or mismatched
   provisioning. Keep deployment values public. The companion infrastructure
   change, reference verification and rendering with the target chart version
   precede any deployment PR. This proposal changes no environments.
4. **Fence old writers before cutover.** Pause new issuance, drain background
   jobs and confirm no legacy process can accept more work. A rolling mix of
   memory and DynamoDB writers breaks uniqueness. A disposable stage can start
   empty only after the owner confirms old credentials need no protection.
   Otherwise preserve the live process until a complete, trusted private
   snapshot is available. The current binary has no export endpoint and
   restarting it to add one loses its map. A snapshot of one process also
   cannot recover earlier lost state. Import validated active records with
   conditional creates, check counts and contents privately and remove the
   temporary export. The public log omits `U` and `sub`. If coverage cannot
   be proven, pause issuance for affected schemas until all potentially
   untracked credentials expire (at most one credential lifetime after the last
   possible verification, allowing for clock skew).
5. **Verify and reopen.** Test an enrollment across a pod restart, a conflicting
   subject, recovery and independent Work and School claims. Reopen gradually
   and watch failures. After the first durable write, roll back only to a
   compatible table-backed release or pause issuance. For disaster recovery,
   fence writers, restore to a separate table, verify metadata, TTL and grants,
   then reconcile every write after the restore point. Apply the same coverage
   rule if a gap remains. Never serve from an empty or stale restore.

## Local integration test

Start DynamoDB Local on loopback. The test uses disposable local credentials,
creates its own table, exercises conditional writes with independent clients
and removes the table on success.

```sh
docker run --rm -d --name email-reservations-test -p 127.0.0.1:18000:8000 amazon/dynamodb-local@sha256:6ada631ec7aa5fc83446855eb17233e3dad184fec47477e8140c6c569cfe0c86
cargo test --locked --lib dynamodb_local -- --ignored
docker stop email-reservations-test
```

## Operations and acceptance tests

Keep `/alive` local. Validate configuration and access at startup. During a
shared database outage keep status and public proof reads available and fail
reservation operations closed. Do not add a remote table probe per readiness
request. The service emits structured failure logs and debug timings. Before
rollout, configure Datadog to track operation latency, outcomes,
contention, throttles, expired takeovers, uncertain writes, failed rollbacks and
proofs published without confirmed commits. Alert on sustained issuance failures,
commit uncertainty, clock faults or invalid records. Use bounded operation and
error tags. Exclude email, `U`, `sub`, lease IDs, tokens, raw SDK payloads and
keys from telemetry.

- Extend [the lifecycle tests](../tests/state.rs) against both stores. Cover
  canonical aliases, schema isolation, expiry at equality with the old row
  still present, out-of-order verification and renewal rollback.
- Use two independent DynamoDB clients against the same test table. Race
  subjects on an absent key and on expired state. Exactly one can commit.
  Replace lease A with B, then attempt A's commit and rollback. Neither can
  change B or release a credential. Repeat after deletion and recreation.
- Restart between each issuance phase. Inject lost acknowledgements, throttling,
  malformed records, S3 failure, delayed workers and session expiry. Verify
  the HTTP and polling contracts, no delivery on uncertainty, and same-owner
  recovery after a committed but undelivered result.
- Exercise condition expressions using DynamoDB Local in CI. Verify IAM, TTL
  configuration, restore and the cutover procedure in isolated stage data.
  Check that logs and public proof records contain no private reservation data.
