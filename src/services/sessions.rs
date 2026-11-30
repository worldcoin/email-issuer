use super::google::GoogleEvidence;
use crate::{
    error::{Error, Result},
    requests::{BindingChallenge, Subject},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use email_poc_runtime::ISSUANCE_NONCE_DOMAIN;
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const LIFETIME: Duration = Duration::from_secs(300);
pub const MAX_ACTIVE_SESSIONS: usize = 64;

const SHA256_BASE64URL_LEN: usize = 43;
const MIN_VERIFIER_LEN: usize = 43;
const MAX_VERIFIER_LEN: usize = 128;

pub struct Sessions {
    entries: HashMap<String, Session>,
    ttl: Duration,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::with_ttl(LIFETIME)
    }
}

pub struct Session {
    expires: Instant,
    code_challenge: String,
    subject: Subject,
    stage: Stage,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.code_challenge.zeroize();
    }
}

pub enum Stage {
    Created,
    Authorizing(Attempt),
    Exchanging,
    Pending {
        evidence: GoogleEvidence,
        enrollment: Zeroizing<[u8; 32]>,
        challenge: BindingChallenge,
    },
}

pub struct Attempt {
    pub state: String,
    pub nonce: String,
    pub verifier: String,
    pub cookie: String,
    pub enrollment: Zeroizing<[u8; 32]>,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.state.zeroize();
        self.verifier.zeroize();
        self.cookie.zeroize();
    }
}

impl Sessions {
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn create(&mut self, challenge: String, subject: Subject) -> Result<String> {
        self.prune();
        if self.entries.len() >= MAX_ACTIVE_SESSIONS {
            tracing::warn!(
                active = self.entries.len(),
                "Enrollment capacity limit reached"
            );
            return Err(Error::too_many_requests(
                "Too many sign-in attempts. Wait five minutes.",
            ));
        }
        if challenge.len() != SHA256_BASE64URL_LEN
            || !URL_SAFE_NO_PAD
                .decode(&challenge)
                .is_ok_and(|bytes| bytes.len() == 32)
        {
            return Err(Error::bad_request("Invalid enrollment challenge."));
        }
        let id = random_token();
        self.entries.insert(
            id.clone(),
            Session {
                expires: Instant::now() + self.ttl,
                code_challenge: challenge,
                subject,
                stage: Stage::Created,
            },
        );
        Ok(id)
    }

    pub fn authenticate(&mut self, id: &str, verifier: &str) -> Result<&Session> {
        self.authenticate_mut(id, verifier).map(|session| &*session)
    }

    pub fn is_ready(&mut self, id: &str, verifier: &str) -> Result<bool> {
        let session = self.authenticate(id, verifier)?;
        Ok(matches!(session.stage, Stage::Pending { .. }))
    }

    pub fn challenge(&mut self, id: &str, verifier: &str) -> Result<BindingChallenge> {
        let session = self.authenticate(id, verifier)?;
        match &session.stage {
            Stage::Pending { challenge, .. } => Ok(challenge.clone()),
            _ => Err(Error::bad_request("Complete Google sign-in first.")),
        }
    }

    pub fn begin_authorization(&mut self, id: &str, verifier: &str) -> Result<&Attempt> {
        let session = self.authenticate_mut(id, verifier)?;
        if !matches!(session.stage, Stage::Created) {
            return Err(Error::bad_request("This sign-in has already started."));
        }
        let enrollment = Zeroizing::new(random_bytes());
        let mut hasher = Sha256::new();
        hasher.update(ISSUANCE_NONCE_DOMAIN);
        hasher.update(*enrollment);
        hasher.update(session.subject.as_bytes());
        let nonce = URL_SAFE_NO_PAD.encode(hasher.finalize());

        session.stage = Stage::Authorizing(Attempt {
            state: random_token(),
            nonce,
            verifier: random_token(),
            cookie: random_token(),
            enrollment,
        });
        let Stage::Authorizing(attempt) = &session.stage else {
            unreachable!("stage was just set to Authorizing")
        };
        Ok(attempt)
    }

    pub fn take_authorizing_attempt(
        &mut self,
        state: &str,
        cookie: Option<&str>,
    ) -> Option<(String, Attempt)> {
        self.prune();
        let cookie = cookie?;
        let id = self
            .entries
            .iter()
            .find_map(|(id, session)| match &session.stage {
                Stage::Authorizing(attempt)
                    if constant_time_eq(attempt.state.as_bytes(), state.as_bytes())
                        && constant_time_eq(attempt.cookie.as_bytes(), cookie.as_bytes()) =>
                {
                    Some(id.clone())
                }
                _ => None,
            })?;

        let session = self.entries.get_mut(&id)?;
        let Stage::Authorizing(attempt) = std::mem::replace(&mut session.stage, Stage::Exchanging)
        else {
            return None;
        };
        Some((id, attempt))
    }

    pub fn complete_authorization(
        &mut self,
        id: &str,
        evidence: GoogleEvidence,
        enrollment: Zeroizing<[u8; 32]>,
    ) -> bool {
        self.prune();
        let Some(session) = self.entries.get_mut(id) else {
            return false;
        };
        if !matches!(session.stage, Stage::Exchanging) {
            return false;
        }
        session.expires = Instant::now() + self.ttl;
        session.stage = Stage::Pending {
            evidence,
            enrollment,
            challenge: BindingChallenge {
                nonce: random_field(),
                context: random_field(),
            },
        };
        true
    }

    pub fn abort(&mut self, id: &str) {
        self.entries.remove(id);
    }

    pub fn claim_pending(
        &mut self,
        id: &str,
        verifier: &str,
        subject: &Subject,
    ) -> Result<(GoogleEvidence, Zeroizing<[u8; 32]>, BindingChallenge)> {
        let session = self.authenticate(id, verifier)?;
        if &session.subject != subject {
            return Err(Error::bad_request(
                "The Google enrollment belongs to a different World ID subject.",
            ));
        }
        if !matches!(session.stage, Stage::Pending { .. }) {
            return Err(Error::bad_request("Complete Google sign-in first."));
        }
        let mut session = self
            .entries
            .remove(id)
            .expect("authenticated session exists");
        let Stage::Pending {
            evidence,
            enrollment,
            challenge,
        } = std::mem::replace(&mut session.stage, Stage::Created)
        else {
            unreachable!("checked Pending stage above")
        };
        Ok((evidence, enrollment, challenge))
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, session| session.expires > now);
    }

    fn authenticate_mut(&mut self, id: &str, verifier: &str) -> Result<&mut Session> {
        self.prune();
        let session = self
            .entries
            .get_mut(id)
            .ok_or_else(|| Error::bad_request("Sign in again to get a credential."))?;
        if !(MIN_VERIFIER_LEN..=MAX_VERIFIER_LEN).contains(&verifier.len()) {
            return Err(Error::bad_request("The enrollment key is invalid."));
        }
        let computed = digest(verifier);
        if !constant_time_eq(computed.as_bytes(), session.code_challenge.as_bytes()) {
            return Err(Error::bad_request("The enrollment key is invalid."));
        }
        Ok(session)
    }
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes())
}

pub fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes()))
}

pub fn random_bytes() -> [u8; 32] {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Generates a random non-zero BN254 field element encoded as `0x` + 64 lowercase hex digits.
pub fn random_field() -> String {
    loop {
        let mut bytes = random_bytes();
        bytes[0] = 0;
        if bytes.iter().any(|&b| b != 0) {
            return format!("0x{}", hex::encode(bytes));
        }
    }
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock precedes Unix time")
        .as_secs()
}
