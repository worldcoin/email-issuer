use super::{allowlist::AllowlistMatch, jwks::TrustedKeys, provekit::ProveKit};
use crate::{
    Config,
    error::{Error, Result},
    requests::{Category, Operation},
};
use email_poc_runtime::{EvidenceProof, EvidenceStatement, FieldElement};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, time::Duration};
use tokio::{sync::Semaphore, time::timeout};

/// The issuer accepts evidence at most this long after Google issued the token.
pub const MAX_EVIDENCE_AGE_SECS: u64 = 300;
/// Tolerated clock difference between Google and the issuer.
pub const CLOCK_SKEW_SECS: u64 = 60;
const MAX_PROOF_BYTES: usize = 1_500_000;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
const QUEUE_TIMEOUT: Duration = Duration::from_secs(30);
/// Each verification needs about 300 MiB.
const MAX_PARALLEL_VERIFICATIONS: usize = 2;

const INVALID_EVIDENCE: Error = Error::unprocessable(
    "invalid_evidence",
    "The email evidence does not match this issuer.",
);

/// Verifies `proof/evidence` proofs and checks their public statement against policy.
pub struct EvidenceVerifier {
    provekit: ProveKit,
    verifier: PathBuf,
    pub keys: TrustedKeys,
    verifying: Semaphore,
}

impl EvidenceVerifier {
    pub fn new(provekit: ProveKit, verifier: PathBuf, keys: TrustedKeys) -> Self {
        Self {
            provekit,
            verifier,
            keys,
            verifying: Semaphore::new(MAX_PARALLEL_VERIFICATIONS),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.verifier.is_file()
    }

    /// Verifies the ProveKit proof. Its public inputs are the statement the caller checked.
    pub async fn verify_proof(&self, proof: &EvidenceProof) -> Result<()> {
        let size = proof.whir_r1cs_proof.narg_string.len() + proof.whir_r1cs_proof.hints.len();
        if size > MAX_PROOF_BYTES {
            return Err(Error::new(
                axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                "evidence_too_large",
                "The email evidence is too large.",
                false,
            ));
        }
        let _permit = timeout(QUEUE_TIMEOUT, self.verifying.acquire())
            .await
            .map_err(|_| Error::unavailable("verifier_busy", "The verifier is busy. Try again."))?
            .map_err(|_| unavailable())?;
        let directory = tempfile::tempdir().map_err(|_| unavailable())?;
        let path = directory.path().join("evidence.json");
        let bytes = serde_json::to_vec(proof).map_err(|_| unavailable())?;
        tokio::fs::write(&path, bytes)
            .await
            .map_err(|_| unavailable())?;
        self.provekit
            .verify(&self.verifier, &path, VERIFY_TIMEOUT)
            .await
            .map_err(|err| {
                tracing::warn!(reason = %err, "Email evidence proof failed verification");
                Error::unprocessable(
                    "invalid_evidence_proof",
                    "The email evidence proof is invalid.",
                )
            })
    }
}

fn unavailable() -> Error {
    Error::unavailable("verifier_unavailable", "The verifier is not available.")
}

/// These checks do not disclose policy, so they can run before proof verification.
pub fn check_statement(config: &Config, statement: &EvidenceStatement, now: u64) -> Result<()> {
    let client_id = config
        .google_client_id
        .as_deref()
        .ok_or(Error::unavailable(
            "provider_not_configured",
            "The Google client ID is not configured on the issuer.",
        ))?;
    if statement.client_id_hash != hex::encode(Sha256::digest(client_id.as_bytes())) {
        return Err(INVALID_EVIDENCE);
    }
    if statement.verified_at > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(Error::unprocessable(
            "evidence_not_yet_valid",
            "The Google sign-in time is in the future. Check the device clock.",
        ));
    }
    if now.saturating_sub(statement.verified_at) > MAX_EVIDENCE_AGE_SECS
        || now >= statement.expires_at
    {
        return Err(Error::unprocessable(
            "evidence_expired",
            "The Google sign-in is too old. Sign in again.",
        ));
    }
    Ok(())
}

pub fn slot(statement: &EvidenceStatement, category: Category) -> FieldElement {
    match category {
        Category::Work => statement.work_commitment,
        Category::School => statement.school_commitment,
    }
}

/// Only call after verifying the evidence. A renewal must never switch schemas.
pub fn route_verified(
    config: &Config,
    statement: &EvidenceStatement,
    operation: Operation,
    preferred: Option<Category>,
) -> Result<AllowlistMatch> {
    let mut matches = config.allowlist.matches(&statement.domain, &statement.hd);
    matches.retain(|entry| slot(statement, entry.category) != FieldElement::ZERO);
    if operation != Operation::Enroll || matches.len() > 1 {
        let category = preferred.ok_or(Error::unprocessable(
            "category_required",
            "Specify Work or School for this operation.",
        ))?;
        matches.retain(|entry| entry.category == category);
    }
    matches.pop().ok_or(Error::unprocessable(
        "not_eligible",
        "This organization is not supported for the prepared credential.",
    ))
}
