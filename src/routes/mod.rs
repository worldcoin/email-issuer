use crate::{
    AppState,
    error::{Error, Result},
};
use axum::{Json, Router, extract::State, routing::get};
use serde::Serialize;
use std::sync::Arc;

mod credentials;

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/alive", get(ok))
        .route("/ready", get(ready))
        .merge(credentials::handler())
}

async fn ok() -> &'static str {
    "ok"
}

#[derive(Serialize)]
struct ReadyResponse {
    status: &'static str,
}

async fn ready(State(state): State<Arc<AppState>>) -> Result<Json<ReadyResponse>> {
    if state.config.google_client_id.is_none() {
        return Err(Error::unavailable(
            "not_ready",
            "The Google client ID is not configured.",
        ));
    }
    if state.config.allowlist.is_empty() {
        return Err(Error::unavailable(
            "not_ready",
            "Domain allowlist is empty.",
        ));
    }
    if !state.config.provekit_cli.is_file()
        || !state.config.ownership_key.is_file()
        || !state.evidence.is_ready()
    {
        return Err(Error::unavailable(
            "not_ready",
            "Proof verification tools are missing.",
        ));
    }
    state.storage.ready().await?;
    Ok(Json(ReadyResponse { status: "ready" }))
}
