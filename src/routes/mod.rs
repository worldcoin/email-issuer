use crate::{
    AppState,
    error::{Error, Result},
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, header},
    routing::get,
};
use serde::Serialize;
use std::sync::Arc;

mod enrollments;
mod google;

pub(crate) const PROVIDER_NOT_CONFIGURED: Error = Error::unavailable(
    "provider_not_configured",
    "Google OAuth credentials are not configured on the issuer.",
);

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/alive", get(ok))
        .route("/ready", get(ready))
        .merge(enrollments::handler())
        .merge(google::handler())
}

async fn ok() -> &'static str {
    "ok"
}

#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
}

async fn ready(State(state): State<Arc<AppState>>) -> Result<Json<ReadyResponse>> {
    if state.google.is_none() {
        return Err(Error::unavailable(
            "not_ready",
            "Google OAuth credentials are not configured.",
        ));
    }
    if state.config.allowlist.is_empty() {
        return Err(Error::unavailable(
            "not_ready",
            "Domain allowlist is empty.",
        ));
    }
    if !state.config.provekit_cli.is_file() || !state.config.ownership_key.is_file() {
        return Err(Error::unavailable(
            "not_ready",
            "Proof verification tools are missing.",
        ));
    }
    state
        .issuance
        .check_ready()
        .await
        .map_err(|message| Error::unavailable("not_ready", message))?;
    Ok(Json(ReadyResponse { status: "ready" }))
}

pub(crate) fn bearer(headers: &HeaderMap) -> Result<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| {
            Error::unauthorized("missing_authorization", "The enrollment key is missing.")
        })
}
