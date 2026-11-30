use crate::{
    AppState,
    error::{Error, Result},
    requests::{BindingChallenge, EnrollmentRequest, OwnershipSubmission, Subject},
    services::{issuance::IssuanceRecord, issuer::IssuedCredentialResponse},
};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, header},
    routing::{get, post},
};
use email_poc_runtime::{PublicKeyCoords, SCHEMA};
use serde::Serialize;
use std::sync::Arc;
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
#[serde(rename_all = "camelCase")]
struct IssuerMetadataResponse {
    enabled: bool,
    environment: &'static str,
    schema: u64,
    issuer: PublicKeyCoords,
    google_client_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EnrollmentCreatedResponse {
    id: String,
    authorization_url: Url,
}

#[derive(Serialize)]
struct EnrollmentStatusResponse {
    ready: bool,
}

async fn metadata(State(state): State<Arc<AppState>>) -> Json<IssuerMetadataResponse> {
    Json(IssuerMetadataResponse {
        enabled: state.google.is_some(),
        environment: "staging",
        schema: SCHEMA,
        issuer: state.issuer.public_key().clone(),
        google_client_id: state.google.as_ref().map(|g| g.client.client_id.clone()),
    })
}

async fn create(
    State(state): State<Arc<AppState>>,
    Json(input): Json<EnrollmentRequest>,
) -> Result<Json<EnrollmentCreatedResponse>> {
    if state.google.is_none() {
        return Err(Error::unavailable(
            "Add a Google OAuth client file to the issuer.",
        ));
    }
    if input.return_url != state.config.wallet_url.as_str() {
        return Err(Error::bad_request("The return URL is not allowed."));
    }
    let subject = Subject::parse(&input.subject)?;
    let id = state
        .lock_sessions()
        .create(input.code_challenge, subject)?;
    let authorization_url = state.config.authorization_url(&id);
    Ok(Json(EnrollmentCreatedResponse {
        id,
        authorization_url,
    }))
}

async fn status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EnrollmentStatusResponse>> {
    let ready = state.lock_sessions().is_ready(&id, bearer(&headers)?)?;
    Ok(Json(EnrollmentStatusResponse { ready }))
}

async fn challenge(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<BindingChallenge>> {
    let binding = state.lock_sessions().challenge(&id, bearer(&headers)?)?;
    Ok(Json(binding))
}

async fn issue(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<OwnershipSubmission>,
) -> Result<Json<IssuedCredentialResponse>> {
    let client_id = &state
        .google
        .as_ref()
        .ok_or_else(|| Error::unavailable("Google sign-in is unavailable."))?
        .client
        .client_id;
    let subject = Subject::parse(&input.subject)?;
    let (evidence, enrollment, challenge) =
        state
            .lock_sessions()
            .claim_pending(&id, bearer(&headers)?, &subject)?;

    state.ownership.verify(&input, &subject, &challenge).await?;
    let mut response = state
        .issuer
        .issue(&evidence.email, &subject, evidence.verified_at)?;
    let bundle = state
        .issuance
        .prove(&response.credential, &evidence, enrollment, client_id)
        .await?;
    response.issuance = Some(bundle);
    Ok(Json(response))
}

async fn issuance_record(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<IssuanceRecord>> {
    Ok(Json(state.issuance.record(&id).await?))
}

fn bearer(headers: &HeaderMap) -> Result<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| Error::bad_request("The enrollment key is missing."))
}
