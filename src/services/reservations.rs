use super::{constant_time_eq, evidence::MAX_EVIDENCE_AGE_SECS};
use crate::{
    config::load_or_create_key,
    error::{Error, Result},
    requests::Operation,
};
use email_poc_runtime::{CREDENTIAL_TTL_SECS, FieldElement};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{collections::HashMap, path::Path};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const UNIQUENESS_DOMAIN: &[u8] = b"WORLD-ID/EMAIL/UNIQUENESS/PROTOTYPE-HMAC\0";
const EMAIL_ALREADY_CLAIMED: Error = Error::conflict(
    "email_already_claimed",
    "This email address is already linked to another World ID.",
    false,
);
pub(super) const EVIDENCE_ALREADY_USED: Error = Error::conflict(
    "evidence_already_used",
    "This Google sign-in was already used. Sign in again.",
    false,
);

/// Maps the circuit-bound email digest to the uniqueness key `U`.
///
/// PROTOTYPE ONLY. `KeyedHashUniqueness` is an issuer-held HMAC over a deterministic,
/// unsalted digest. The issuer sees the digest, so it can confirm any guessed address
/// (`email_digest(guess) == digest`) with no rate limit. It hides nothing from the issuer and
/// exists only so synthetic accounts can exercise the reservation table. Replace it with the
/// threshold OPRF before any real account uses this service. `Config::validate` refuses to
/// start in production while this is the only implementation.
pub trait EmailUniqueness: Send + Sync {
    fn evaluate(&self, email_digest: FieldElement) -> Result<[u8; 32]>;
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
    fn evaluate(&self, email_digest: FieldElement) -> Result<[u8; 32]> {
        let mut mac = HmacSha256::new_from_slice(&*self.key).map_err(|_| {
            Error::unavailable(
                "uniqueness_unavailable",
                "Email uniqueness check is unavailable.",
            )
        })?;
        mac.update(UNIQUENESS_DOMAIN);
        mac.update(&email_digest.to_be_bytes());
        Ok(mac.finalize().into_bytes().into())
    }
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(super) struct ActiveRecord {
    subject: [u8; 32],
    pub genesis_issued_at: u64,
    pub active_until: u64,
}

/// One accepted request, ready for the atomic reservation and signing step.
pub struct Reservation {
    pub uniqueness_id: [u8; 32],
    pub issuer_schema_id: u64,
    pub subject: [u8; 32],
    pub operation: Operation,
    pub verified_at: u64,
    pub replay_tag: [u8; 32],
    /// Keep the replay marker until the evidence can no longer be accepted.
    pub replay_until: u64,
}

/// Email reservations keyed by `(U, issuer_schema_id)`, plus consumed sign-in replay tags.
///
/// Work and School are separate namespaces: one address may hold one of each. One Google
/// sign-in yields at most one credential, across both schemas.
#[derive(Default)]
pub struct Reservations {
    entries: HashMap<([u8; 32], u64), ActiveRecord>,
    replays: HashMap<[u8; 32], u64>,
}

impl Reservations {
    /// Applies the reservation rule, then calls `sign(genesis, expiry)`. Records the reservation
    /// and the replay marker only if signing succeeds. Run it under the state lock so that the
    /// check, the signature, and the commit are one atomic step.
    pub fn reserve_and_sign<T>(
        &mut self,
        request: &Reservation,
        now: u64,
        sign: impl FnOnce(u64, u64) -> Result<T>,
    ) -> Result<T> {
        self.prune(now);
        if self.replays.contains_key(&request.replay_tag) {
            return Err(EVIDENCE_ALREADY_USED);
        }
        let key = (request.uniqueness_id, request.issuer_schema_id);
        let next = request.transition(self.entries.get(&key).copied(), now)?;
        let signed = sign(next.genesis_issued_at, next.active_until)?;
        self.entries.insert(key, next);
        self.replays
            .insert(request.replay_tag, request.replay_until);
        Ok(signed)
    }

    pub fn prune(&mut self, now: u64) {
        // Keep the expiry watermark until no pre-expiry evidence can still be accepted.
        self.entries
            .retain(|_, record| record.active_until.saturating_add(MAX_EVIDENCE_AGE_SECS) > now);
        self.replays.retain(|_, until| *until > now);
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.replays.is_empty()
    }
}

impl Reservation {
    pub(super) fn transition(
        &self,
        existing: Option<ActiveRecord>,
        now: u64,
    ) -> Result<ActiveRecord> {
        let request = self;
        // A signup just before expiry cannot transfer the address after expiry.
        if let Some(record) = existing
            && record.active_until <= now
            && request.verified_at < record.active_until
        {
            return Err(Error::conflict(
                "sign_in_again",
                "Sign in again after the previous credential expired.",
                false,
            ));
        }
        let existing = existing.filter(|record| record.active_until > now);
        let next = match (request.operation, existing) {
            (_, Some(record)) if !constant_time_eq(&record.subject, &request.subject) => {
                return Err(EMAIL_ALREADY_CLAIMED);
            }
            (Operation::Enroll, None) => ActiveRecord {
                subject: request.subject,
                genesis_issued_at: request.verified_at,
                active_until: next_expiry(request.verified_at)?,
            },
            (Operation::Enroll, Some(_)) => {
                return Err(Error::conflict(
                    "email_already_enrolled",
                    "This email is already enrolled for your World ID. Use renew or reissue.",
                    false,
                ));
            }
            (Operation::Renew | Operation::Reissue, None) => {
                return Err(Error::conflict(
                    "reservation_not_found",
                    "No active enrollment exists for this email. Enroll instead.",
                    false,
                ));
            }
            (Operation::Renew, Some(record)) => {
                let active_until = next_expiry(request.verified_at)?;
                if active_until <= record.active_until {
                    return Err(Error::conflict(
                        "renewal_not_later",
                        "Renewal needs a newer sign-in than the current credential.",
                        false,
                    ));
                }
                ActiveRecord {
                    active_until,
                    ..record
                }
            }
            (Operation::Reissue, Some(record)) => record,
        };

        Ok(next)
    }
}

fn next_expiry(verified_at: u64) -> Result<u64> {
    verified_at
        .checked_add(CREDENTIAL_TTL_SECS)
        .ok_or_else(|| Error::unavailable("expiry_overflow", "Credential expiry overflow."))
}
