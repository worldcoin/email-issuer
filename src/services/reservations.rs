use super::sessions::{constant_time_eq, random_bytes};
use crate::{
    config::load_or_create_key,
    error::{Error, Result},
    requests::Operation,
};
use email_poc_runtime::CREDENTIAL_TTL_SECS;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    collections::{HashMap, hash_map::Entry},
    path::Path,
};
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

#[derive(Clone, Copy)]
struct ActiveRecord {
    subject: [u8; 32],
    genesis_issued_at: u64,
    active_until: u64,
}

enum EntryState {
    Active(ActiveRecord),
    Pending {
        lease_id: [u8; 32],
        previous: Option<ActiveRecord>,
        next: ActiveRecord,
        lease_expires_at: u64,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct ReservationLease {
    key: ([u8; 32], u64),
    lease_id: [u8; 32],
    pub genesis_issued_at: u64,
    pub expires_at: u64,
}

/// Active email uniqueness reservation table keyed by `(U, issuer_schema_id)`.
///
/// Separate schemas (`work` and `school`) have independent namespaces, allowing an overlapping
/// dual-list domain address to hold both a Work ID and a School ID concurrently if desired.
#[derive(Default)]
pub struct Reservations {
    entries: HashMap<([u8; 32], u64), EntryState>,
}

impl Reservations {
    pub fn begin(
        &mut self,
        uniqueness_id: [u8; 32],
        issuer_schema_id: u64,
        subject: &[u8; 32],
        operation: Operation,
        now_secs: u64,
    ) -> Result<ReservationLease> {
        self.prune_expired(now_secs);
        let key = (uniqueness_id, issuer_schema_id);
        let existing = match self.entries.get(&key) {
            None => None,
            Some(EntryState::Active(record)) => Some(*record),
            Some(EntryState::Pending { next, .. }) => {
                return Err(if constant_time_eq(&next.subject, subject) {
                    Error::conflict(
                        "issuance_in_progress",
                        "Credential issuance for this email is already in progress.",
                        true,
                    )
                } else {
                    EMAIL_ALREADY_CLAIMED
                });
            }
        };

        let next = match (operation, existing) {
            (_, Some(record)) if !constant_time_eq(&record.subject, subject) => {
                return Err(EMAIL_ALREADY_CLAIMED);
            }
            (Operation::Enroll, None) => ActiveRecord {
                subject: *subject,
                genesis_issued_at: now_secs,
                active_until: next_expiry(now_secs)?,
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
            (Operation::Renew, Some(record)) => ActiveRecord {
                active_until: next_expiry(now_secs)?,
                ..record
            },
            (Operation::Reissue, Some(record)) => record,
        };

        let lease_id = random_bytes();
        self.entries.insert(
            key,
            EntryState::Pending {
                lease_id,
                previous: existing,
                next,
                lease_expires_at: now_secs.saturating_add(PENDING_LEASE_TTL_SECS),
            },
        );
        Ok(ReservationLease {
            key,
            lease_id,
            genesis_issued_at: next.genesis_issued_at,
            expires_at: next.active_until,
        })
    }

    pub fn commit(&mut self, lease: &ReservationLease) {
        if let Entry::Occupied(mut entry) = self.entries.entry(lease.key)
            && let EntryState::Pending { lease_id, next, .. } = entry.get()
            && constant_time_eq(lease_id, &lease.lease_id)
        {
            entry.insert(EntryState::Active(*next));
        }
    }

    pub fn rollback(&mut self, lease: &ReservationLease) {
        if let Entry::Occupied(mut entry) = self.entries.entry(lease.key)
            && let EntryState::Pending {
                lease_id, previous, ..
            } = entry.get()
            && constant_time_eq(lease_id, &lease.lease_id)
        {
            match *previous {
                Some(prev) => {
                    entry.insert(EntryState::Active(prev));
                }
                None => {
                    entry.remove();
                }
            }
        }
    }

    pub fn prune_expired(&mut self, now_secs: u64) {
        self.entries.retain(|_, state| match *state {
            EntryState::Active(record) => record.active_until > now_secs,
            EntryState::Pending {
                previous,
                lease_expires_at,
                ..
            } => {
                if lease_expires_at > now_secs {
                    return true;
                }
                match previous.filter(|prev| prev.active_until > now_secs) {
                    Some(prev) => {
                        *state = EntryState::Active(prev);
                        true
                    }
                    None => false,
                }
            }
        });
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn next_expiry(now_secs: u64) -> Result<u64> {
    now_secs
        .checked_add(CREDENTIAL_TTL_SECS)
        .ok_or_else(|| Error::unavailable("expiry_overflow", "Credential expiry overflow."))
}
