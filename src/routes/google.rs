use crate::{
    AppState,
    error::{Error, Result},
    requests::{AuthorizeRequest, Callback},
    services::google::GoogleError,
};
use axum::{
    Form, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use std::sync::Arc;

const OAUTH_COOKIE: &str = "email_issuer_oauth";
const COOKIE_PATH: &str = "/v1/google/callback";
const COOKIE_MAX_AGE_SECS: i64 = 300;

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/enrollments/{id}/authorize", post(authorize))
        .route("/v1/google/callback", get(callback))
}

async fn authorize(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    jar: CookieJar,
    headers: HeaderMap,
    Form(input): Form<AuthorizeRequest>,
) -> Result<Response> {
    let expected_origin = state.config.wallet_origin();
    if headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        != Some(expected_origin.as_str())
    {
        return Err(Error::bad_request("Start sign-in from the wallet."));
    }
    let google = state
        .google
        .as_ref()
        .ok_or_else(|| Error::unavailable("Google sign-in is not configured."))?;
    let callback_url = state.config.callback_url();

    let (redirect_url, cookie_value) = {
        let mut sessions = state.lock_sessions();
        let attempt = sessions.begin_authorization(&id, &input.verifier)?;
        (
            google.authorization_url(attempt, &callback_url),
            attempt.cookie.clone(),
        )
    };

    let cookie = Cookie::build((OAUTH_COOKIE, cookie_value))
        .http_only(true)
        .same_site(SameSite::Lax)
        .path(COOKIE_PATH)
        .secure(state.config.is_https())
        .max_age(time::Duration::seconds(COOKIE_MAX_AGE_SECS))
        .build();

    Ok((jar.add(cookie), Redirect::to(redirect_url.as_str())).into_response())
}

async fn callback(
    State(state): State<Arc<AppState>>,
    Query(input): Query<Callback>,
    jar: CookieJar,
) -> Response {
    let Some(oauth_state) = input.state.as_deref() else {
        return finish(&state, "failed", jar);
    };
    let cookie_value = jar.get(OAUTH_COOKIE).map(Cookie::value);
    let Some((id, attempt)) = state
        .lock_sessions()
        .take_authorizing_attempt(oauth_state, cookie_value)
    else {
        return finish(&state, "failed", jar);
    };

    if input.error.is_some() {
        state.lock_sessions().abort(&id);
        return finish(&state, "cancelled", jar);
    }

    let (Some(code), Some(google)) = (input.code.as_deref(), state.google.as_ref()) else {
        state.lock_sessions().abort(&id);
        return finish(&state, "failed", jar);
    };

    let callback_url = state.config.callback_url();
    match google.exchange(code, &attempt, &callback_url).await {
        Ok(evidence) => {
            if state.lock_sessions().complete_authorization(
                &id,
                evidence,
                attempt.enrollment.clone(),
            ) {
                finish(&state, "ready", jar)
            } else {
                finish(&state, "failed", jar)
            }
        }
        Err(GoogleError::Email) => {
            state.lock_sessions().abort(&id);
            finish(&state, "email", jar)
        }
        Err(GoogleError::Token) => {
            state.lock_sessions().abort(&id);
            finish(&state, "failed", jar)
        }
    }
}

fn finish(state: &AppState, status: &str, jar: CookieJar) -> Response {
    let mut url = state.config.wallet_url.clone();
    url.query_pairs_mut().append_pair("google", status);
    let removal = Cookie::build(OAUTH_COOKIE)
        .http_only(true)
        .same_site(SameSite::Lax)
        .path(COOKIE_PATH)
        .secure(state.config.is_https())
        .build();
    (jar.remove(removal), Redirect::to(url.as_str())).into_response()
}
