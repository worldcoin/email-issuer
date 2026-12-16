use super::sessions::{constant_time_eq, now, random_bytes};
use crate::{
    config::load_or_create_key,
    error::{Error, Result},
    requests::Operation,
};
use email_poc_runtime::CREDENTIAL_TTL_SECS;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{collections::HashMap, path::Path, sync::Mutex, time::Instant};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const UNIQUENESS_DOMAIN: &[u8] = b"WORLD-ID/EMAIL/UNIQUENESS\0";
const PENDING_LEASE_TTL_SECS: u64 = 600;
const EMAIL_ALREADY_CLAIMED: Error = Error::conflict(
    "email_already_claimed",
    "This email address is already linked to another World ID.",
    false,
);

/// Derives the non-invertible uniqueness identifier `U` for a Policy v1 canonical email address.
///
/// TODO(oprf): Replace `KeyedHashUniqueness` with the World ID threshold BabyJubJub OPRF client
/// (`WIP-100 §3.4/§3.6`, domain separator `WORLD-ID/EMAIL/UNIQUENESS`) once the dedicated
/// `oprf_key_id` is provisioned on the OPRF nodes.
pub trait EmailUniqueness: Send + Sync {
    fn evaluate(&self, canonical_email: &str) -> Result<[u8; 32]>;
}

pub struct KeyedHashUniqueness {
    key: Zeroizing<[u8; 32]>,
}

impl KeyedHashUniqueness {
    pub fn from_key(key: Zeroizing<[u8; 32]>) -> Self {
        Self { key }
    }

    pub fn load_or_create(
        configured: Option<Zeroizing<[u8; 32]>>,
        directory: &Path,
        require_configured: bool,
    ) -> anyhow::Result<Self> {
        let key = load_or_create_key(
            configured,
            directory,
            "uniqueness-key.json",
            "UNIQUENESS_KEY",
            require_configured,
        )?;
        Ok(Self::from_key(key))
    }
}

impl EmailUniqueness for KeyedHashUniqueness {
    fn evaluate(&self, canonical_email: &str) -> Result<[u8; 32]> {
        let mut mac = HmacSha256::new_from_slice(&*self.key).map_err(|_| {
            Error::unavailable(
                "uniqueness_unavailable",
                "Email uniqueness check is unavailable.",
            )
        })?;
        mac.update(UNIQUENESS_DOMAIN);
        mac.update(canonical_email.as_bytes());
        Ok(mac.finalize().into_bytes().into())
    }
}

mod dynamodb;

const UNAVAILABLE: Error = Error::unavailable(
    "reservation_unavailable",
    "The email reservation service is unavailable.",
);
const LEASE_LOST: Error = Error::conflict(
    "reservation_lease_lost",
    "The reservation expired or changed. Start a new verification.",
    true,
);
const STALE: Error = Error::conflict(
    "stale_verification",
    "Sign in again to refresh email verification.",
    true,
);

type Key = ([u8; 32], u64);

#[derive(Clone, Copy, PartialEq, Eq)]
struct ActiveRecord {
    subject: [u8; 32],
    genesis_issued_at: u64,
    active_until: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Pending {
    lease_until: u64,
    next: ActiveRecord,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Record {
    revision: [u8; 32],
    active: Option<ActiveRecord>,
    pending: Option<Pending>,
}

impl Record {
    fn purge_at(self) -> u64 {
        self.active
            .map_or(0, |a| a.active_until)
            .max(self.pending.map_or(0, |p| p.lease_until))
    }

    fn committed(active: ActiveRecord) -> Self {
        Self {
            revision: random_bytes(),
            active: Some(active),
            pending: None,
        }
    }
}

pub struct ReservationLease {
    key: Key,
    id: [u8; 32],
    previous: Option<ActiveRecord>,
    proposal: Pending,
}

impl std::fmt::Debug for ReservationLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReservationLease([redacted])")
    }
}

impl ReservationLease {
    pub fn genesis_issued_at(&self) -> u64 {
        self.proposal.next.genesis_issued_at
    }

    pub fn expires_at(&self) -> u64 {
        self.proposal.next.active_until
    }

    pub fn lease_until(&self) -> u64 {
        self.proposal.lease_until
    }

    fn record(&self) -> Record {
        Record {
            revision: self.id,
            active: self.previous,
            pending: Some(self.proposal),
        }
    }
}

// Expiry is evaluated at acquisition time. The earlier provider verification
// timestamp determines the signed dates only.
fn propose(
    key: Key,
    existing: Option<Record>,
    subject: &[u8; 32],
    operation: Operation,
    verified_at: u64,
    now: u64,
) -> Result<ReservationLease> {
    let candidate = verified_at.checked_add(CREDENTIAL_TTL_SECS).ok_or(STALE)?;
    if verified_at == 0 || verified_at > now || candidate <= now {
        return Err(STALE);
    }
    if let Some(pending) = existing
        .and_then(|r| r.pending)
        .filter(|p| p.lease_until > now)
    {
        return Err(if constant_time_eq(&pending.next.subject, subject) {
            Error::conflict(
                "issuance_in_progress",
                "Credential issuance for this email is already in progress.",
                true,
            )
        } else {
            EMAIL_ALREADY_CLAIMED
        });
    }
    let previous = existing
        .and_then(|r| r.active)
        .filter(|a| a.active_until > now);
    let next = match (operation, previous) {
        (_, Some(record)) if !constant_time_eq(&record.subject, subject) => {
            return Err(EMAIL_ALREADY_CLAIMED);
        }
        (Operation::Enroll, None) => ActiveRecord {
            subject: *subject,
            genesis_issued_at: verified_at,
            active_until: candidate,
        },
        (Operation::Enroll, Some(_)) => {
            return Err(Error::conflict(
                "email_already_enrolled",
                "This email is already enrolled for your World ID. Use renew or reissue.",
                false,
            ));
        }
        (Operation::Renew | Operation::Reissue, None) => {
            return Err(Error::not_found(
                "reservation_not_found",
                "No active enrollment exists for this email. Start a new enrollment instead.",
            ));
        }
        (_, Some(record))
            if verified_at < record.genesis_issued_at || candidate < record.active_until =>
        {
            return Err(STALE);
        }
        (Operation::Renew, Some(record)) => ActiveRecord {
            active_until: candidate,
            ..record
        },
        (Operation::Reissue, Some(record)) => record,
    };
    let deadline = now.checked_add(PENDING_LEASE_TTL_SECS).ok_or(UNAVAILABLE)?;
    let lease_until = deadline.min(previous.unwrap_or(next).active_until);
    Ok(ReservationLease {
        key,
        id: random_bytes(),
        previous,
        proposal: Pending { lease_until, next },
    })
}

enum Backend {
    Memory(Mutex<HashMap<Key, Record>>),
    Dynamo(dynamodb::Table),
}

pub struct Reservations {
    backend: Backend,
    started: Instant,
    started_at: u64,
}

impl Default for Reservations {
    fn default() -> Self {
        Self::new(Backend::Memory(Mutex::default()))
    }
}

impl Reservations {
    fn new(backend: Backend) -> Self {
        Self {
            backend,
            started: Instant::now(),
            started_at: now(),
        }
    }

    // A forward clock step could release a still-valid address. Hosts must
    // also synchronize UTC before startup, since this detects only local drift.
    fn checked_now(&self) -> Result<u64> {
        let wall = now();
        if wall.abs_diff(self.started_at + self.started.elapsed().as_secs()) > 5 {
            tracing::error!("Reservation clock diverged from monotonic elapsed time");
            return Err(UNAVAILABLE);
        }
        Ok(wall)
    }

    pub async fn from_config(config: &crate::Config) -> anyhow::Result<Self> {
        match &config.reservations_table {
            Some(name) => Ok(Self::new(Backend::Dynamo(
                dynamodb::Table::connect(config, name).await?,
            ))),
            None if !config.requires_provisioned_secrets() => Ok(Self::default()),
            None => anyhow::bail!("RESERVATIONS_TABLE is required"),
        }
    }

    pub async fn begin(
        &self,
        uniqueness_id: [u8; 32],
        issuer_schema_id: u64,
        subject: &[u8; 32],
        operation: Operation,
        verified_at: u64,
    ) -> Result<ReservationLease> {
        let key = (uniqueness_id, issuer_schema_id);
        let acquire = |existing| {
            propose(
                key,
                existing,
                subject,
                operation,
                verified_at,
                self.checked_now()?,
            )
        };
        match &self.backend {
            Backend::Memory(entries) => {
                let mut entries = entries.lock().map_err(|_| UNAVAILABLE)?;
                let lease = acquire(entries.get(&key).copied())?;
                entries.insert(key, lease.record());
                Ok(lease)
            }
            Backend::Dynamo(table) => table.run("begin", table.begin(key, acquire)).await,
        }
    }

    pub async fn commit(&self, lease: &ReservationLease) -> Result<()> {
        if self.checked_now()? >= lease.lease_until() {
            return Err(LEASE_LOST);
        }
        self.finish(lease, true).await?;
        // A delayed acknowledgement must not release an expired credential.
        if self.checked_now()? >= lease.lease_until() {
            return Err(LEASE_LOST);
        }
        Ok(())
    }

    pub async fn rollback(&self, lease: &ReservationLease) -> Result<()> {
        self.finish(lease, false).await
    }

    async fn finish(&self, lease: &ReservationLease, commit: bool) -> Result<()> {
        let active = if commit {
            Some(lease.proposal.next)
        } else {
            let now = self.checked_now()?;
            lease.previous.filter(|a| a.active_until > now)
        };
        let replacement = active.map(Record::committed);
        let changed = match &self.backend {
            Backend::Memory(entries) => {
                let mut entries = entries.lock().map_err(|_| UNAVAILABLE)?;
                if entries.get(&lease.key) != Some(&lease.record()) {
                    return Err(LEASE_LOST);
                }
                if let Some(row) = replacement {
                    entries.insert(lease.key, row);
                } else {
                    entries.remove(&lease.key);
                }
                true
            }
            Backend::Dynamo(table) => {
                table
                    .run(
                        if commit { "commit" } else { "rollback" },
                        table.finish(lease, replacement, commit),
                    )
                    .await?
            }
        };
        if !changed {
            return Err(LEASE_LOST);
        }
        Ok(())
    }

    pub fn prune_expired(&self, now: u64) {
        if let Backend::Memory(entries) = &self.backend {
            if self.checked_now().is_err() {
                return;
            }
            match entries.lock() {
                Ok(mut rows) => rows.retain(|_, row| row.purge_at() > now),
                Err(_) => tracing::error!("Cannot prune poisoned reservation store"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Operation::*;

    #[tokio::test]
    async fn clock_fault_prevents_acquisition_and_commit() {
        let mut store = Reservations::default();
        let lease = store
            .begin([7; 32], 1, &[1; 32], Enroll, now())
            .await
            .unwrap();
        store.started_at -= 60;
        assert_eq!(store.commit(&lease).await.unwrap_err(), UNAVAILABLE);
        assert_eq!(
            store
                .begin([7; 32], 2, &[1; 32], Enroll, now())
                .await
                .unwrap_err(),
            UNAVAILABLE
        );
    }

    #[test]
    fn acquisition_time_is_independent_of_verification_and_expiry_is_inclusive() {
        let key = ([7; 32], 1);
        let owner = [1; 32];
        let first = propose(key, None, &owner, Enroll, 100, 300).unwrap();
        assert_eq!(first.lease_until(), 900);
        assert_eq!(first.record().purge_at(), 900);
        assert_eq!(first.genesis_issued_at(), 100);
        assert_eq!(first.expires_at(), 100 + CREDENTIAL_TTL_SECS);
        let active = Some(Record::committed(first.proposal.next));
        let end = first.expires_at();
        let renewal = propose(key, active, &owner, Renew, end - 30, end - 1).unwrap();
        assert_eq!(renewal.lease_until(), end);
        let row = Some(renewal.record());
        assert_eq!(
            propose(key, row, &owner, Reissue, end, end)
                .unwrap_err()
                .code,
            "reservation_not_found"
        );
        let reassigned = propose(key, row, &[2; 32], Enroll, end, end).unwrap();
        assert_eq!(reassigned.genesis_issued_at(), end);
    }

    #[test]
    fn expired_renewal_restores_prior_owner_and_stale_evidence_cannot_shorten_expiry() {
        let key = ([7; 32], 1);
        let owner = [1; 32];
        let active = ActiveRecord {
            subject: owner,
            genesis_issued_at: 100,
            active_until: 200 + CREDENTIAL_TTL_SECS,
        };
        let row = Some(Record::committed(active));
        for operation in [Renew, Reissue] {
            assert_eq!(
                propose(key, row, &owner, operation, 199, 300).unwrap_err(),
                STALE
            );
        }
        let renewal = propose(key, row, &owner, Renew, 300, 300).unwrap();
        assert_eq!(renewal.record().purge_at(), active.active_until);
        let row = Some(renewal.record());
        assert_eq!(
            propose(key, row, &[2; 32], Enroll, 900, 900).unwrap_err(),
            EMAIL_ALREADY_CLAIMED
        );
        let restored = propose(key, row, &owner, Reissue, 900, 900).unwrap();
        assert_eq!(restored.expires_at(), active.active_until);
    }
}
