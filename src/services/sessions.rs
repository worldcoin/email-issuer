use super::{allowlist::ResolvedOrganization, google::GoogleEvidence, issuer::CompletedCredential};
use crate::{
    error::{Error, ErrorBody, Result},
    requests::{
        BindingChallenge, Category, Operation, Provider, Subject, Subjects, format_rfc3339,
    },
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use email_poc_runtime::ISSUANCE_NONCE_DOMAIN;
use rand::{RngCore, rngs::OsRng};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const LIFETIME: Duration = Duration::from_secs(300);
pub const HANDOFF_LIFETIME: Duration = Duration::from_secs(60);
pub const CHALLENGE_LIFETIME: Duration = Duration::from_secs(300);
pub const MAX_ACTIVE_SESSIONS: usize = 256;
pub const DEFAULT_RETRY_AFTER_MS: u64 = 1000;

const SHA256_BASE64URL_LEN: usize = 43;
const MIN_VERIFIER_LEN: usize = 43;
const MAX_VERIFIER_LEN: usize = 128;
const MIN_PROCESSING_TTL: Duration = Duration::from_secs(360);

pub struct Sessions {
    entries: HashMap<String, Session>,
    ttl: Duration,
    handoff_ttl: Duration,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::with_ttl(LIFETIME)
    }
}

pub struct Session {
    expires: Instant,
    expires_unix: u64,
    code_challenge: String,
    return_url: Url,
    provider: Provider,
    subjects: Subjects,
    preferred_category: Option<Category>,
    operation: Operation,
    stage: Stage,
}

impl Session {
    fn set_expiry(&mut self, ttl: Duration) {
        (self.expires, self.expires_unix) = expiry(ttl);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.code_challenge.zeroize();
    }
}

struct ActiveChallenge {
    challenge: BindingChallenge,
    expires: Instant,
}

pub struct ReadyState {
    pub evidence: GoogleEvidence,
    pub enrollment: Zeroizing<[u8; 32]>,
    pub resolved: ResolvedOrganization,
    pub issuer_schema_id: u64,
    callback_code_digest: String,
    challenge: Option<ActiveChallenge>,
}

pub enum Stage {
    Created,
    HandoffIssued {
        token_digest: String,
        expires: Instant,
    },
    Authorizing(Attempt),
    Exchanging,
    Ready(Box<ReadyState>),
    Verifying(Box<ReadyState>),
    Processing {
        category: Category,
        issuer_schema_id: u64,
    },
    Completed(Box<CompletedCredential>),
    Failed(ErrorBody),
}

impl Stage {
    fn take_verifying(&mut self) -> Option<Box<ReadyState>> {
        match std::mem::replace(self, Self::Created) {
            Self::Verifying(ready) => Some(ready),
            other => {
                *self = other;
                None
            }
        }
    }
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

pub struct TakenAttempt {
    pub id: String,
    pub return_url: Url,
    pub subjects: Subjects,
    pub preferred_category: Option<Category>,
    pub attempt: Attempt,
}

pub struct VerificationSnapshot {
    pub challenge: BindingChallenge,
    pub issuer_schema_id: u64,
    pub operation: Operation,
    pub canonical_email: Zeroizing<String>,
    pub verified_at: u64,
}

pub struct ProcessingPayload {
    pub evidence: GoogleEvidence,
    pub enrollment: Zeroizing<[u8; 32]>,
    pub subjects: Subjects,
    pub resolved: ResolvedOrganization,
    pub issuer_schema_id: u64,
    pub provider: Provider,
    pub operation: Operation,
}

#[derive(Serialize)]
#[serde(
    tag = "status",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum EnrollmentStatusView {
    Created {
        expires_at: String,
    },
    Authorizing {
        expires_at: String,
    },
    /// Omits everything derived from the signed-in email: the bearer alone does not prove that
    /// its holder received the callback redirect. `/challenge` returns those details.
    Ready {
        operation: Operation,
        expires_at: String,
    },
    Processing {
        category: Category,
        issuer_schema_id: u64,
        retry_after_ms: u64,
    },
    Completed {
        result: Box<CompletedCredential>,
    },
    Failed {
        #[serde(flatten)]
        body: ErrorBody,
    },
}

impl Sessions {
    pub fn with_ttl(ttl: Duration) -> Self {
        Self::with_ttls(ttl, HANDOFF_LIFETIME.min(ttl))
    }

    pub fn with_ttls(ttl: Duration, handoff_ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
            handoff_ttl,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn create(
        &mut self,
        code_challenge: String,
        return_url: Url,
        provider: Provider,
        subjects: Subjects,
        preferred_category: Option<Category>,
        operation: Operation,
    ) -> Result<(String, String)> {
        self.prune();
        if self.entries.len() >= MAX_ACTIVE_SESSIONS {
            tracing::warn!(
                active = self.entries.len(),
                "Enrollment capacity limit reached"
            );
            return Err(Error::too_many_requests(
                "too_many_enrollments",
                "Too many sign-in attempts. Wait a few minutes and try again.",
            ));
        }
        if code_challenge.len() != SHA256_BASE64URL_LEN
            || !URL_SAFE_NO_PAD
                .decode(&code_challenge)
                .is_ok_and(|bytes| bytes.len() == 32)
        {
            return Err(Error::bad_request(
                "invalid_code_challenge",
                "Invalid enrollment PKCE code challenge.",
            ));
        }
        let id = random_token();
        let (expires, expires_unix) = expiry(self.ttl);
        self.entries.insert(
            id.clone(),
            Session {
                expires,
                expires_unix,
                code_challenge,
                return_url,
                provider,
                subjects,
                preferred_category,
                operation,
                stage: Stage::Created,
            },
        );
        Ok((id, format_rfc3339(expires_unix)))
    }

    pub fn authenticate(&mut self, id: &str, verifier: &str) -> Result<&Session> {
        self.authenticate_mut(id, verifier).map(|session| &*session)
    }

    pub fn status(&mut self, id: &str, verifier: &str) -> Result<EnrollmentStatusView> {
        let session = self.authenticate(id, verifier)?;
        let expires_at = format_rfc3339(session.expires_unix);
        Ok(match &session.stage {
            Stage::Created => EnrollmentStatusView::Created { expires_at },
            Stage::HandoffIssued { .. } | Stage::Authorizing(_) | Stage::Exchanging => {
                EnrollmentStatusView::Authorizing { expires_at }
            }
            Stage::Ready(_) | Stage::Verifying(_) => EnrollmentStatusView::Ready {
                operation: session.operation,
                expires_at,
            },
            Stage::Processing {
                category,
                issuer_schema_id,
            } => EnrollmentStatusView::Processing {
                category: *category,
                issuer_schema_id: *issuer_schema_id,
                retry_after_ms: DEFAULT_RETRY_AFTER_MS,
            },
            Stage::Completed(result) => EnrollmentStatusView::Completed {
                result: result.clone(),
            },
            Stage::Failed(body) => EnrollmentStatusView::Failed { body: body.clone() },
        })
    }

    /// Mints a short-lived, single-use opaque token for `GET /v1/enrollments/{id}/start?token=...`.
    pub fn issue_handoff(&mut self, id: &str, verifier: &str) -> Result<(String, String)> {
        let handoff_ttl = self.handoff_ttl;
        let session = self.authenticate_mut(id, verifier)?;
        if !matches!(session.stage, Stage::Created) {
            return Err(Error::conflict(
                "authorization_already_started",
                "Sign-in for this enrollment has already started.",
                false,
            ));
        }
        let raw_token = random_token();
        let expires_unix = now().saturating_add(handoff_ttl.as_secs().max(1));
        session.stage = Stage::HandoffIssued {
            token_digest: digest(&raw_token),
            expires: Instant::now() + handoff_ttl,
        };
        Ok((raw_token, format_rfc3339(expires_unix)))
    }

    /// Consumes the single-use handoff token and creates the OAuth attempt + HttpOnly cookie value.
    pub fn consume_handoff(&mut self, id: &str, raw_token: &str) -> Result<&Attempt> {
        self.prune();
        let session = self.entries.get_mut(id).ok_or_else(|| {
            Error::not_found(
                "enrollment_not_found",
                "Enrollment was not found or has expired. Start sign-in again.",
            )
        })?;
        let Stage::HandoffIssued {
            token_digest,
            expires,
        } = &session.stage
        else {
            return Err(Error::unauthorized(
                "invalid_handoff_token",
                "This sign-in link has already been used or is invalid.",
            ));
        };
        if Instant::now() >= *expires {
            let err = Error::unauthorized(
                "handoff_token_expired",
                "This sign-in link has expired. Start sign-in again.",
            );
            session.stage = Stage::Failed(err.body());
            return Err(err);
        }
        verify_secret_digest(
            raw_token,
            token_digest,
            Error::unauthorized("invalid_handoff_token", "This sign-in link is invalid."),
        )?;

        let enrollment = Zeroizing::new(random_bytes());
        let nonce = compute_enrollment_nonce(&enrollment, session.subjects);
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
    ) -> Option<TakenAttempt> {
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
        Some(TakenAttempt {
            id,
            return_url: session.return_url.clone(),
            subjects: session.subjects,
            preferred_category: session.preferred_category,
            attempt,
        })
    }

    /// Moves an `Exchanging` session to `Ready` and returns a fresh callback code for the return
    /// redirect. Only the code's digest is kept. `/challenge` requires the code together with the
    /// bearer, so a party that holds the bearer but not the redirect cannot continue.
    pub fn complete_authorization(
        &mut self,
        id: &str,
        evidence: GoogleEvidence,
        enrollment: Zeroizing<[u8; 32]>,
        resolved: ResolvedOrganization,
        issuer_schema_id: u64,
    ) -> Option<Zeroizing<String>> {
        self.prune();
        let ttl = self.ttl;
        let session = self.entries.get_mut(id)?;
        if !matches!(session.stage, Stage::Exchanging) {
            return None;
        }
        let callback_code = Zeroizing::new(random_token());
        session.set_expiry(ttl);
        session.stage = Stage::Ready(Box::new(ReadyState {
            evidence,
            enrollment,
            resolved,
            issuer_schema_id,
            callback_code_digest: digest(&callback_code),
            challenge: None,
        }));
        Some(callback_code)
    }

    pub fn fail(&mut self, id: &str, error: ErrorBody) {
        self.finish_stage(id, Stage::Failed(error));
    }

    pub fn complete_issuance(&mut self, id: &str, result: CompletedCredential) {
        self.finish_stage(id, Stage::Completed(Box::new(result)));
    }

    /// Generates a fresh, single-use WIP-103 §3.3/§3.4 ownership challenge for a `Ready` enrollment.
    ///
    /// Requires the callback code from this enrollment's return redirect. The code stays valid
    /// while the enrollment is `Ready`, so a client can request a new challenge after a
    /// recoverable proof failure. It stops working when the enrollment leaves `Ready`.
    pub fn issue_challenge(
        &mut self,
        id: &str,
        verifier: &str,
        callback_code: &str,
    ) -> Result<BindingChallenge> {
        let session = self.authenticate_mut(id, verifier)?;
        let operation = session.operation;
        let Stage::Ready(ready) = &mut session.stage else {
            return Err(Error::conflict(
                "enrollment_not_ready",
                "Complete Google sign-in before requesting a challenge.",
                false,
            ));
        };
        verify_secret_digest(
            callback_code,
            &ready.callback_code_digest,
            Error::unauthorized(
                "invalid_callback_code",
                "The sign-in callback code is invalid. Start sign-in again.",
            ),
        )?;
        let (expires, expires_unix) = expiry(CHALLENGE_LIFETIME);
        let challenge = BindingChallenge {
            challenge_id: random_token(),
            nonce: random_field(),
            context: operation.context_field().to_string(),
            operation,
            category: ready.resolved.category,
            category_mask: ready.resolved.category_mask,
            organization: ready.resolved.organization.clone(),
            issuer_schema_id: ready.issuer_schema_id,
            expires_at: format_rfc3339(expires_unix),
        };
        ready.challenge = Some(ActiveChallenge {
            challenge: challenge.clone(),
            expires,
        });
        Ok(challenge)
    }

    /// Consumes the active single-use WIP-103 challenge and locks the session in `Verifying`.
    pub fn begin_verification(
        &mut self,
        id: &str,
        verifier: &str,
        subject: Subject,
    ) -> Result<VerificationSnapshot> {
        let session = self.authenticate_mut(id, verifier)?;
        let Stage::Ready(ready) = &mut session.stage else {
            return Err(match &session.stage {
                Stage::Processing { .. } | Stage::Verifying(_) => Error::conflict(
                    "issuance_in_progress",
                    "Credential issuance is already in progress. Poll the enrollment status.",
                    true,
                ),
                Stage::Completed(_) => Error::conflict(
                    "enrollment_already_completed",
                    "This enrollment is already completed. Fetch the result via GET.",
                    false,
                ),
                _ => Error::conflict(
                    "enrollment_not_ready",
                    "Complete Google sign-in first.",
                    false,
                ),
            });
        };

        if session.subjects.for_category(ready.resolved.category) != Some(subject) {
            return Err(Error::bad_request(
                "subject_mismatch",
                "The submitted subject does not match the resolved credential category.",
            ));
        }
        let Some(active) = ready.challenge.take() else {
            return Err(Error::bad_request(
                "challenge_required",
                "Request a fresh ownership challenge before submitting a credential proof.",
            ));
        };
        if Instant::now() >= active.expires {
            return Err(Error::bad_request(
                "challenge_expired",
                "The ownership challenge has expired. Request a new challenge and try again.",
            ));
        }

        let snapshot = VerificationSnapshot {
            challenge: active.challenge,
            issuer_schema_id: ready.issuer_schema_id,
            operation: session.operation,
            canonical_email: Zeroizing::new(ready.evidence.email.clone()),
            verified_at: ready.evidence.verified_at,
        };
        if let Stage::Ready(ready) = std::mem::replace(&mut session.stage, Stage::Created) {
            session.stage = Stage::Verifying(ready);
        }
        Ok(snapshot)
    }

    /// Restores a `Verifying` session to `Ready` (with its consumed challenge cleared) so a client
    /// can retry with a fresh challenge after a recoverable proof or gateway failure.
    pub fn cancel_verification(&mut self, id: &str) {
        if let Some(session) = self.entries.get_mut(id)
            && let Some(ready) = session.stage.take_verifying()
        {
            session.stage = Stage::Ready(ready);
        }
    }

    /// Promotes a `Verifying` session to `Processing` and returns the evidence needed for signing/proving.
    pub fn enter_processing(&mut self, id: &str) -> Result<ProcessingPayload> {
        let ttl = self.ttl;
        let session = self.entries.get_mut(id).ok_or_else(|| {
            Error::not_found(
                "enrollment_not_found",
                "Enrollment expired while verifying the ownership proof.",
            )
        })?;
        let ready = session.stage.take_verifying().ok_or_else(|| {
            Error::conflict(
                "enrollment_not_ready",
                "Enrollment is no longer awaiting proof verification.",
                false,
            )
        })?;
        let category = ready.resolved.category;
        let issuer_schema_id = ready.issuer_schema_id;
        session.set_expiry(ttl.max(MIN_PROCESSING_TTL));
        session.stage = Stage::Processing {
            category,
            issuer_schema_id,
        };
        Ok(ProcessingPayload {
            evidence: ready.evidence,
            enrollment: ready.enrollment,
            subjects: session.subjects,
            resolved: ready.resolved,
            issuer_schema_id,
            provider: session.provider,
            operation: session.operation,
        })
    }

    pub fn prune(&mut self) {
        let now = Instant::now();
        self.entries.retain(|_, session| session.expires > now);
    }

    fn finish_stage(&mut self, id: &str, stage: Stage) {
        let ttl = self.ttl;
        if let Some(session) = self.entries.get_mut(id) {
            session.set_expiry(ttl);
            session.stage = stage;
        }
    }

    fn authenticate_mut(&mut self, id: &str, verifier: &str) -> Result<&mut Session> {
        self.prune();
        let session = self.entries.get_mut(id).ok_or_else(|| {
            Error::not_found(
                "enrollment_not_found",
                "Enrollment was not found or has expired. Sign in again.",
            )
        })?;
        verify_secret_digest(
            verifier,
            &session.code_challenge,
            Error::unauthorized("invalid_verifier", "The enrollment key is invalid."),
        )?;
        Ok(session)
    }
}

fn verify_secret_digest(raw: &str, expected_digest: &str, err: Error) -> Result<()> {
    if !(MIN_VERIFIER_LEN..=MAX_VERIFIER_LEN).contains(&raw.len())
        || !constant_time_eq(digest(raw).as_bytes(), expected_digest.as_bytes())
    {
        return Err(err);
    }
    Ok(())
}

fn expiry(ttl: Duration) -> (Instant, u64) {
    (Instant::now() + ttl, now().saturating_add(ttl.as_secs()))
}

/// Computes `base64url(SHA256("world-id/email-issue/v2" || enrollment[32] || work_sub[32] || school_sub[32]))`.
pub fn compute_enrollment_nonce(enrollment: &[u8; 32], subjects: Subjects) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ISSUANCE_NONCE_DOMAIN);
    hasher.update(enrollment);
    hasher.update(subjects.field_for(Category::Work).to_be_bytes());
    hasher.update(subjects.field_for(Category::School).to_be_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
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
