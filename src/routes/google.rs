use super::{PROVIDER_NOT_CONFIGURED, bearer};
use crate::{
    AppState,
    error::{Error, Result},
    requests::{Callback, Category, StartQuery},
    services::google::GoogleError,
};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use serde::Serialize;
use std::sync::Arc;
use url::Url;

const OAUTH_COOKIE: &str = "email_issuer_oauth";
const COOKIE_PATH: &str = "/v1/google/callback";
const COOKIE_MAX_AGE_SECS: i64 = 300;

pub fn handler() -> Router<Arc<AppState>> {
    Router::new()
        .route("/v1/enrollments/{id}/authorize", post(authorize))
        .route("/v1/enrollments/{id}/start", get(start))
        .route("/v1/google/callback", get(callback))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthorizeResponse {
    authorization_url: Url,
    expires_at: String,
}

/// Authenticated JSON endpoint returning a short-lived, single-use opaque GET handoff URL
/// suitable for both browser redirects and native mobile `ASWebAuthenticationSession` / Custom Tabs.
async fn authorize(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<AuthorizeResponse>> {
    if state.google.is_none() {
        return Err(PROVIDER_NOT_CONFIGURED);
    }
    let (token, expires_at) = state
        .lock_sessions()
        .issue_handoff(&id, bearer(&headers)?)?;
    Ok(Json(AuthorizeResponse {
        authorization_url: state.config.start_url(&id, &token),
        expires_at,
    }))
}

/// Consumes the single-use handoff token, binds an `HttpOnly` cookie, and redirects to Google OAuth.
async fn start(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<StartQuery>,
    jar: CookieJar,
) -> Result<Response> {
    let raw_token = query.token.as_deref().ok_or_else(|| {
        Error::unauthorized(
            "invalid_handoff_token",
            "The sign-in link token is missing.",
        )
    })?;
    let google = state.google.as_ref().ok_or(PROVIDER_NOT_CONFIGURED)?;
    let callback_url = state.config.callback_url();

    let (redirect_url, cookie_value) = {
        let mut sessions = state.lock_sessions();
        let attempt = sessions.consume_handoff(&id, raw_token)?;
        (
            google.authorization_url(attempt, &callback_url),
            attempt.cookie.clone(),
        )
    };

    let cookie = oauth_cookie(&state, cookie_value, Some(COOKIE_MAX_AGE_SECS));
    Ok((jar.add(cookie), Redirect::to(redirect_url.as_str())).into_response())
}

async fn callback(
    State(state): State<Arc<AppState>>,
    Query(input): Query<Callback>,
    jar: CookieJar,
) -> Response {
    let fallback_url = state.config.default_return_url().clone();
    let cookie_value = jar.get(OAUTH_COOKIE).map(Cookie::value);
    let Some(taken) = input.state.as_deref().and_then(|oauth_state| {
        state
            .lock_sessions()
            .take_authorizing_attempt(oauth_state, cookie_value)
    }) else {
        return redirect_failed(&state, fallback_url, "invalid_oauth_state", None, jar);
    };

    if input.error.is_some() {
        state.lock_sessions().fail(
            &taken.id,
            Error::bad_request("oauth_cancelled", "Google sign-in was cancelled.").body(),
        );
        return redirect(&state, taken.return_url, "cancelled", &[], jar);
    }

    let (Some(code), Some(google)) = (input.code.as_deref(), state.google.as_ref()) else {
        let err = Error::unavailable("provider_error", "Google sign-in did not complete.");
        return fail_callback(&state, &taken.id, taken.return_url, err, None, jar);
    };

    let callback_url = state.config.callback_url();
    let evidence = match google.exchange(code, &taken.attempt, &callback_url).await {
        Ok(evidence) => evidence,
        Err(GoogleError::Email) => {
            let err = Error::bad_request(
                "invalid_email",
                "Use a verified Google Workspace work or school email address.",
            );
            return fail_callback(&state, &taken.id, taken.return_url, err, None, jar);
        }
        Err(GoogleError::Token) => {
            let err = Error::unavailable("provider_error", "Google sign-in could not be verified.");
            return fail_callback(&state, &taken.id, taken.return_url, err, None, jar);
        }
    };

    let Some(resolved) =
        state
            .config
            .allowlist
            .resolve(&evidence.domain, &evidence.hd, taken.preferred_category)
    else {
        let err = Error::bad_request(
            "email_not_allowlisted",
            "This organization domain is not currently supported.",
        );
        return fail_callback(&state, &taken.id, taken.return_url, err, None, jar);
    };

    let category = resolved.category;
    if taken.subjects.for_category(category).is_none() {
        let err = Error::bad_request(
            "category_mismatch",
            "The signed-in email belongs to a category not requested in this enrollment.",
        );
        return fail_callback(
            &state,
            &taken.id,
            taken.return_url,
            err,
            Some(category),
            jar,
        );
    }

    let issuer_schema_id = state.config.schema_id_for(category);
    let callback_code = state.lock_sessions().complete_authorization(
        &taken.id,
        evidence,
        taken.attempt.enrollment.clone(),
        resolved,
        issuer_schema_id,
    );
    match callback_code {
        // Only the success redirect carries the callback code.
        Some(code) => redirect(
            &state,
            taken.return_url,
            "ready",
            &[("category", category.as_str()), ("callbackCode", &code)],
            jar,
        ),
        None => redirect_failed(&state, taken.return_url, "enrollment_expired", None, jar),
    }
}

fn fail_callback(
    state: &AppState,
    id: &str,
    return_url: Url,
    err: Error,
    category: Option<Category>,
    jar: CookieJar,
) -> Response {
    state.lock_sessions().fail(id, err.body());
    redirect_failed(state, return_url, err.code, category, jar)
}

fn redirect_failed(
    state: &AppState,
    url: Url,
    error_code: &str,
    category: Option<Category>,
    jar: CookieJar,
) -> Response {
    match category {
        Some(cat) => redirect(
            state,
            url,
            "failed",
            &[("error", error_code), ("category", cat.as_str())],
            jar,
        ),
        None => redirect(state, url, "failed", &[("error", error_code)], jar),
    }
}

fn redirect(
    state: &AppState,
    mut url: Url,
    status: &str,
    extra: &[(&str, &str)],
    jar: CookieJar,
) -> Response {
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair("provider", "google")
            .append_pair("status", status);
        for &(key, value) in extra {
            query.append_pair(key, value);
        }
    }
    let removal = oauth_cookie(state, String::new(), None);
    (jar.remove(removal), Redirect::to(url.as_str())).into_response()
}

fn oauth_cookie(state: &AppState, value: String, max_age_secs: Option<i64>) -> Cookie<'static> {
    let mut builder = Cookie::build((OAUTH_COOKIE, value))
        .http_only(true)
        .same_site(SameSite::Lax)
        .path(COOKIE_PATH)
        .secure(state.config.is_https());
    if let Some(secs) = max_age_secs {
        builder = builder.max_age(time::Duration::seconds(secs));
    }
    builder.build()
}
