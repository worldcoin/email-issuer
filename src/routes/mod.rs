use crate::AppState;
use axum::{Router, routing::get};
use std::sync::Arc;

mod enrollments;
mod google;

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .merge(enrollments::handler())
        .merge(google::handler())
}
