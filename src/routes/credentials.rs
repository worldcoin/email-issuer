//! Client-proven email credential issuance.
//!
//! 1. `GET /v1/issuer`: deployment metadata. The client pins what it trusts.
//! 2. `POST /v1/challenges`: verify evidence, select the schema and issue a WIP-103 challenge.
//! 3. `POST /v1/credentials`: open the selected subject and prove ownership to obtain a credential.
//!
//! The issuer never receives the Google token, the email address, or the email salt.

use crate::{
    AppState,
    error::{Error, Result},
    requests::{
        Challenge, ChallengeRequest, CredentialRequest, CredentialResponse, Environment,
        format_rfc3339, is_lowercase_hex,
    },
    services::{
        challenges::{CHALLENGE_LIFETIME, PendingChallenge},
        evidence::{MAX_EVIDENCE_AGE_SECS, check_statement, route_verified, slot},
        now,
        reservations::Reservation,
    },
};
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use email_poc_runtime::{
    CREDENTIAL_TTL_SECS, CredentialParams, EvidenceStatement, FieldElement, POLICY_ID,
    PublicKeyCoords, evidence_digest, ownership_context, subject_commitment,
};
use serde::Serialize;
use std::sync::Arc;

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/issuer", get(metadata))
        .route("/v1/challenges", post(challenge))
        .route("/v1/credentials", post(credential))
}

#[derive(Serialize)]
struct SchemasResponse {
    work: u64,
    school: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuerMetadataResponse {
    environment: Environment,
    /// Bound into every WIP-103 context.
    deployment: String,
    schemas: SchemasResponse,
    policy_version: u64,
    credential_ttl_seconds: u64,
    max_evidence_age_seconds: u64,
    challenge_ttl_seconds: u64,
    providers: &'static [&'static str],
    google_client_id: Option<String>,
    issuer: PublicKeyCoords,
    /// The evidence circuit the issuer verifies.
    evidence_circuit: &'static str,
    /// How the issuer derives the uniqueness key. `prototype-issuer-hmac` lets the issuer
    /// confirm guessed addresses; do not use it with real accounts.
    uniqueness: &'static str,
}

async fn metadata(State(state): State<Arc<AppState>>) -> Json<IssuerMetadataResponse> {
    Json(IssuerMetadataResponse {
        environment: state.config.environment,
        deployment: state.config.public_origin(),
        schemas: SchemasResponse {
            work: state.config.work_schema_id,
            school: state.config.school_schema_id,
        },
        policy_version: POLICY_ID,
        credential_ttl_seconds: CREDENTIAL_TTL_SECS,
        max_evidence_age_seconds: MAX_EVIDENCE_AGE_SECS,
        challenge_ttl_seconds: CHALLENGE_LIFETIME.as_secs(),
        providers: &["google"],
        google_client_id: state.config.google_client_id.clone(),
        issuer: state.issuer.public_key().clone(),
        evidence_circuit: "google-email-evidence-v1",
        uniqueness: "prototype-issuer-hmac",
    })
}

async fn challenge(
    State(state): State<Arc<AppState>>,
    Json(input): Json<ChallengeRequest>,
) -> Result<(StatusCode, Json<Challenge>)> {
    let malformed = |_| Error::bad_request("invalid_evidence", "The email evidence is malformed.");
    let statement =
        EvidenceStatement::from_public_inputs(&input.evidence.public_inputs).map_err(malformed)?;
    check_statement(&state.config, &statement, now())?;
    let digest = evidence_digest(&input.evidence).map_err(malformed)?;
    state.evidence.keys.check(&statement.modulus).await?;
    state.evidence.verify_proof(&input.evidence).await?;

    // Do not disclose allowlist membership until the Google evidence has verified.
    let issued_at = now();
    check_statement(&state.config, &statement, issued_at)?;
    let matched = route_verified(
        &state.config,
        &statement,
        input.operation,
        input.preferred_category,
    )?;
    let issuer_schema_id = state.config.schema_id_for(matched.category);
    let context = ownership_context(
        &state.config.public_origin(),
        input.operation.as_str(),
        issuer_schema_id,
        &digest,
    );
    let expires_at = (issued_at + CHALLENGE_LIFETIME.as_secs())
        .min(statement.expires_at)
        .min(statement.verified_at + MAX_EVIDENCE_AGE_SECS + 1);
    let uniqueness_id = state.uniqueness.evaluate(statement.digest)?;
    let pending = PendingChallenge::new(
        input.operation,
        issuer_schema_id,
        statement,
        context,
        expires_at,
        uniqueness_id,
    );
    let id = state.storage.create(&pending).await?;
    Ok((
        StatusCode::CREATED,
        Json(Challenge {
            challenge_id: id,
            nonce: pending.nonce.to_string(),
            context: pending.context.to_string(),
            operation: pending.operation,
            category: matched.category,
            organization: matched.organization,
            issuer_schema_id,
            expires_at: format_rfc3339(expires_at),
        }),
    ))
}

async fn credential(
    State(state): State<Arc<AppState>>,
    Json(input): Json<CredentialRequest>,
) -> Result<(StatusCode, Json<CredentialResponse>)> {
    let challenge = state.storage.take(&input.challenge_id).await?;
    let statement = &challenge.statement;
    let issuer_schema_id = challenge.issuer_schema_id;
    let category = state
        .config
        .category_for(issuer_schema_id)
        .ok_or(Error::unprocessable(
            "unknown_schema",
            "The schema is no longer supported.",
        ))?;
    let mut opening = [0; 32];
    if input.subject == FieldElement::ZERO
        || !is_lowercase_hex(&input.opening, 64)
        || hex::decode_to_slice(&input.opening, &mut opening).is_err()
        || subject_commitment(issuer_schema_id, input.subject, &opening)
            != slot(statement, category)
    {
        return Err(Error::unprocessable(
            "invalid_subject_opening",
            "The subject does not open the selected slot.",
        ));
    }
    check_statement(&state.config, statement, now())?;
    state
        .ownership
        .verify(
            &input.ownership_proof,
            input.subject,
            challenge.nonce,
            challenge.context,
        )
        .await?;

    // Re-check time and policy before committing the reservation and replay marker.
    state.evidence.keys.check(&statement.modulus).await?;
    check_statement(&state.config, statement, now())?;
    let matched = state
        .config
        .allowlist
        .find(category, &statement.domain, &statement.hd)
        .ok_or(Error::unprocessable(
            "not_eligible",
            "The organization is no longer eligible.",
        ))?;
    let reservation = Reservation {
        uniqueness_id: challenge.uniqueness_id,
        issuer_schema_id,
        subject: input.subject.to_be_bytes(),
        operation: challenge.operation,
        verified_at: statement.verified_at,
        replay_tag: statement.replay_tag.to_be_bytes(),
        replay_until: statement.verified_at + MAX_EVIDENCE_AGE_SECS + 1,
    };
    let credential = state
        .storage
        .reserve_and_sign(&reservation, challenge.expires, |genesis, expiry| {
            state.issuer.issue(
                statement.commitment,
                CredentialParams {
                    issuer_schema_id,
                    subject: input.subject,
                    genesis_issued_at: genesis,
                    expires_at: expiry,
                    verified_at: statement.verified_at,
                },
            )
        })
        .await?;

    tracing::info!(
        issuer_schema_id,
        operation = challenge.operation.as_str(),
        "Issued email credential from client evidence"
    );
    Ok((
        StatusCode::CREATED,
        Json(CredentialResponse {
            credential,
            category: matched.category,
            issuer_schema_id,
            operation: challenge.operation,
            organization: matched.organization,
        }),
    ))
}
