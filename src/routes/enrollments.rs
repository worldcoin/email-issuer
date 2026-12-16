use super::{PROVIDER_NOT_CONFIGURED, bearer};
use crate::{
    AppState,
    error::{Error, Result},
    requests::{
        BindingChallenge, Category, EnrollmentRequest, Environment, OwnershipSubmission, Subject,
        Subjects,
    },
    services::{
        issuer::CompletedCredential,
        reservations::ReservationLease,
        sessions::{
            DEFAULT_RETRY_AFTER_MS, EnrollmentStatusView, ProcessingPayload, VerificationSnapshot,
        },
        storage::IMMUTABLE_CACHE_CONTROL,
    },
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use email_poc_runtime::{CREDENTIAL_TTL_SECS, CredentialParams, POLICY_ID, PublicKeyCoords};
use serde::Serialize;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;
use url::Url;

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/issuer", get(metadata))
        .route("/v1/issuances/{id}", get(issuance_record))
        .route("/v1/enrollments", post(create))
        .route("/v1/enrollments/{id}", get(status))
        .route("/v1/enrollments/{id}/challenge", post(challenge))
        .route("/v1/enrollments/{id}/credential", post(issue))
}

#[derive(Serialize)]
struct SchemasResponse {
    work: u64,
    school: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuerMetadataResponse {
    enabled: bool,
    environment: Environment,
    schemas: SchemasResponse,
    policy_version: u64,
    credential_ttl_seconds: u64,
    providers: &'static [&'static str],
    issuer: PublicKeyCoords,
    google_client_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollmentCreatedResponse {
    id: String,
    authorize_url: Url,
    expires_at: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CredentialAcceptedResponse {
    status: &'static str,
    category: Category,
    issuer_schema_id: u64,
    retry_after_ms: u64,
}

async fn metadata(State(state): State<Arc<AppState>>) -> Json<IssuerMetadataResponse> {
    Json(IssuerMetadataResponse {
        enabled: state.google.is_some(),
        environment: state.config.environment,
        schemas: SchemasResponse {
            work: state.config.work_schema_id,
            school: state.config.school_schema_id,
        },
        policy_version: POLICY_ID,
        credential_ttl_seconds: CREDENTIAL_TTL_SECS,
        providers: &["google"],
        issuer: state.issuer.public_key().clone(),
        google_client_id: state.google.as_ref().map(|g| g.client.client_id.clone()),
    })
}

async fn create(
    State(state): State<Arc<AppState>>,
    Json(input): Json<EnrollmentRequest>,
) -> Result<(StatusCode, Json<EnrollmentCreatedResponse>)> {
    if state.google.is_none() {
        return Err(PROVIDER_NOT_CONFIGURED);
    }
    let Some(return_url) = state.config.match_return_url(&input.return_url) else {
        return Err(Error::bad_request(
            "invalid_return_url",
            "The return URL is not allowed.",
        ));
    };
    let subjects = Subjects::parse(input.subjects)?;
    let (id, expires_at) = state.lock_sessions().create(
        input.code_challenge,
        return_url,
        input.provider,
        subjects,
        input.preferred_category,
        input.operation,
    )?;
    let authorize_url = state.config.authorize_url(&id);
    Ok((
        StatusCode::CREATED,
        Json(EnrollmentCreatedResponse {
            id,
            authorize_url,
            expires_at,
        }),
    ))
}

async fn status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EnrollmentStatusView>> {
    let view = state.lock_sessions().status(&id, bearer(&headers)?)?;
    Ok(Json(view))
}

async fn challenge(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<BindingChallenge>> {
    let binding = state
        .lock_sessions()
        .issue_challenge(&id, bearer(&headers)?)?;
    Ok(Json(binding))
}

async fn issue(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<OwnershipSubmission>,
) -> Result<(StatusCode, Json<CredentialAcceptedResponse>)> {
    let client_id = state
        .google
        .as_ref()
        .ok_or(PROVIDER_NOT_CONFIGURED)?
        .client
        .client_id
        .clone();
    let verifier = bearer(&headers)?;
    let subject = Subject::parse(&input.subject)?;
    let snapshot = state
        .lock_sessions()
        .begin_verification(&id, verifier, subject)?;

    let lease = match verify_and_reserve(&state, &input, subject, &snapshot).await {
        Ok(lease) => lease,
        Err(err) => {
            state.lock_sessions().cancel_verification(&id);
            return Err(err);
        }
    };

    let processing = state.lock_sessions().enter_processing(&id);
    let payload = match processing {
        Ok(payload) => payload,
        Err(err) => {
            rollback(&state, &lease).await;
            return Err(err);
        }
    };

    let category = payload.resolved.category;
    let issuer_schema_id = payload.issuer_schema_id;
    let bg_state = Arc::clone(&state);
    let bg_id = id.clone();
    tokio::spawn(async move {
        run_issuance_job(bg_state, bg_id, subject, payload, lease, client_id).await;
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(CredentialAcceptedResponse {
            status: "processing",
            category,
            issuer_schema_id,
            retry_after_ms: DEFAULT_RETRY_AFTER_MS,
        }),
    ))
}

async fn verify_and_reserve(
    state: &AppState,
    input: &OwnershipSubmission,
    subject: Subject,
    snapshot: &VerificationSnapshot,
) -> Result<ReservationLease> {
    state
        .ownership
        .verify(input, subject, &snapshot.challenge)
        .await?;
    let uniqueness_id = state.uniqueness.evaluate(&snapshot.canonical_email)?;
    state
        .reservations
        .begin(
            uniqueness_id,
            snapshot.issuer_schema_id,
            &subject.to_bytes(),
            snapshot.operation,
            snapshot.verified_at,
        )
        .await
}

async fn rollback(state: &AppState, lease: &ReservationLease) {
    if let Err(err) = state.reservations.rollback(lease).await {
        tracing::warn!(
            code = err.code,
            "Reservation rollback failed, leaving recovery to lease expiry"
        );
    }
}

async fn run_issuance_job(
    state: Arc<AppState>,
    enrollment_id: String,
    subject: Subject,
    payload: ProcessingPayload,
    lease: ReservationLease,
    client_id: String,
) {
    // Leave time for commit and polling before the SDK's 330-second deadline.
    let remaining = lease
        .lease_until()
        .saturating_sub(crate::services::sessions::now());
    let budget = Duration::from_secs(remaining.saturating_sub(2).min(310));
    let outcome: Result<CompletedCredential> = timeout(budget, async {
        let issued = state.issuer.issue(
            &payload.evidence.email,
            CredentialParams {
                issuer_schema_id: payload.issuer_schema_id,
                subject: subject.as_field(),
                genesis_issued_at: lease.genesis_issued_at(),
                expires_at: lease.expires_at(),
                verified_at: payload.evidence.verified_at,
                category_mask: payload.resolved.category_mask,
            },
        )?;
        let summary = state
            .issuance
            .prove(
                &issued,
                &payload.evidence,
                payload.enrollment,
                &payload.subjects,
                &client_id,
            )
            .await?;
        Ok(CompletedCredential {
            category: payload.resolved.category,
            category_mask: payload.resolved.category_mask,
            issuer_schema_id: payload.issuer_schema_id,
            environment: state.config.environment,
            provider: payload.provider,
            operation: payload.operation,
            binding: "world-id",
            email: issued.email,
            domain: issued.domain,
            organization: payload.resolved.organization,
            credential: issued.credential,
            issuer: issued.issuer,
            issuance: summary,
        })
    })
    .await
    .unwrap_or_else(|_| {
        Err(Error::unavailable(
            "issuance_timeout",
            "Credential issuance timed out.",
        ))
    });

    match outcome {
        Ok(completed) => {
            // The proof may already be public. Never release the signed credential
            // or compensate an uncertain commit unless we know the write outcome.
            if let Err(err) = state.reservations.commit(&lease).await {
                tracing::error!(
                    code = err.code,
                    "Published proof without confirmed reservation"
                );
                state.lock_sessions().fail(&enrollment_id, err.body());
                return;
            }
            state
                .lock_sessions()
                .complete_issuance(&enrollment_id, completed);
        }
        Err(err) => {
            rollback(&state, &lease).await;
            state.lock_sessions().fail(&enrollment_id, err.body());
        }
    }
}

async fn issuance_record(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Response> {
    let record = state.issuance.record(&id).await?;
    let mut response = Json(record).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(IMMUTABLE_CACHE_CONTROL),
    );
    Ok(response)
}
