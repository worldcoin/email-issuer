use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use email_issuer::{
    AppState, Config,
    server::build_router,
    services::sessions::{digest, random_token},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;
use url::Url;

const WALLET_URL: &str = "http://localhost:4173/email-poc";
const WALLET_ORIGIN: &str = "http://localhost:4173";
const PUBLIC_URL: &str = "http://localhost:4180";

fn test_config(private_dir: &std::path::Path) -> Config {
    Config {
        listen: "127.0.0.1:4180".parse().unwrap(),
        public_url: PUBLIC_URL.parse().unwrap(),
        wallet_url: WALLET_URL.parse().unwrap(),
        gateway_url: "http://localhost:4188/is-valid-root".parse().unwrap(),
        private_dir: private_dir.to_path_buf(),
        issuer_key: private_dir.join("issuer-key.json"),
        google_client: private_dir.join("google-client.json"),
        provekit_cli: PathBuf::from("proof/.tools/bin/provekit-cli"),
        ownership_key: PathBuf::from("artifacts/ownership.pkv"),
        issuance_prover: PathBuf::from("artifacts/issuance.pkp"),
        issuance_verifier: PathBuf::from("artifacts/issuance.pkv"),
    }
}

fn test_app(with_google: bool) -> (tempfile::TempDir, axum::Router) {
    let private_dir = tempfile::tempdir().unwrap();
    if with_google {
        std::fs::write(
            private_dir.path().join("google-client.json"),
            serde_json::to_vec(&json!({
                "installed": {
                    "client_id": "test-google-client",
                    "client_secret": "test-google-secret",
                }
            }))
            .unwrap(),
        )
        .unwrap();
    }

    let config = test_config(private_dir.path());
    let state = Arc::new(AppState::new(config).unwrap());
    (private_dir, build_router(state))
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn health_and_metadata_report_configuration_and_security_headers() {
    let (_dir_disabled, disabled_app) = test_app(false);
    let health = disabled_app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    assert_eq!(
        health.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        health.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    assert_eq!(
        health
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    assert_eq!(
        health.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );

    let disabled_meta = json_body(
        disabled_app
            .clone()
            .oneshot(Request::get("/v1/issuer").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(disabled_meta["enabled"], false);
    assert_eq!(disabled_meta["schema"], 65_001);
    assert!(disabled_meta["googleClientId"].is_null());

    // Enrollment fails with 503 when Google OAuth credentials are absent.
    let unavailable = disabled_app
        .oneshot(
            Request::post("/v1/enrollments")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, WALLET_ORIGIN)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "returnUrl": WALLET_URL,
                        "codeChallenge": digest(&random_token()),
                        "subject": format!("0x{:064x}", 1),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);

    let (_dir_enabled, enabled_app) = test_app(true);
    let enabled_meta = json_body(
        enabled_app
            .oneshot(Request::get("/v1/issuer").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(enabled_meta["enabled"], true);
    assert_eq!(enabled_meta["googleClientId"], "test-google-client");
}

#[tokio::test]
async fn enrollment_and_oauth_handoff_enforce_origin_cookie_and_cancellation() {
    let (_dir, app) = test_app(true);
    let verifier = random_token();
    let subject = format!("0x{:064x}", 7);

    // Unapproved browser origins are blocked by middleware.
    let bad_origin = app
        .clone()
        .oneshot(
            Request::post("/v1/enrollments")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::BAD_REQUEST);

    let created_res = app
        .clone()
        .oneshot(
            Request::post("/v1/enrollments")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, WALLET_ORIGIN)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "returnUrl": WALLET_URL,
                        "codeChallenge": digest(&verifier),
                        "subject": subject,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_res.status(), StatusCode::OK);
    let created = json_body(created_res).await;
    let id = created["id"].as_str().unwrap();
    let auth_path = Url::parse(created["authorizationUrl"].as_str().unwrap())
        .unwrap()
        .path()
        .to_owned();

    // Authorize requires the wallet Origin header even when PUBLIC_URL is otherwise allowed.
    let missing_wallet_origin = app
        .clone()
        .oneshot(
            Request::post(&auth_path)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("verifier={verifier}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_wallet_origin.status(), StatusCode::BAD_REQUEST);

    let authorize = app
        .clone()
        .oneshot(
            Request::post(&auth_path)
                .header(header::ORIGIN, WALLET_ORIGIN)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("verifier={verifier}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize.status(), StatusCode::SEE_OTHER);
    let location = Url::parse(
        authorize
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let set_cookie = authorize
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Lax"));
    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
    let state_param: String = location
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();

    // Callback without state redirects cleanly to wallet failure instead of returning plain-text 400.
    let missing_state_cb = app
        .clone()
        .oneshot(
            Request::get("/v1/google/callback?error=access_denied")
                .header(header::COOKIE, &cookie_pair)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_state_cb.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        missing_state_cb.headers().get(header::LOCATION).unwrap(),
        "http://localhost:4173/email-poc?google=failed"
    );

    // Callback without the HttpOnly cookie fails without evicting the active OAuth session.
    let unauthenticated_cb = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/google/callback?state={state_param}&code=abc"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        unauthenticated_cb.headers().get(header::LOCATION).unwrap(),
        "http://localhost:4173/email-poc?google=failed"
    );

    // User cancellation with valid cookie clears the enrollment session cleanly.
    let cancelled_cb = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/google/callback?state={state_param}&error=access_denied"
            ))
            .header(header::COOKIE, &cookie_pair)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        cancelled_cb.headers().get(header::LOCATION).unwrap(),
        "http://localhost:4173/email-poc?google=cancelled"
    );

    let after_cancel = app
        .oneshot(
            Request::get(format!("/v1/enrollments/{id}"))
                .header(header::AUTHORIZATION, format!("Bearer {verifier}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_cancel.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn issuance_record_endpoint_validates_id_and_serves_saved_records() {
    let (private_dir, app) = test_app(true);

    let malformed = app
        .clone()
        .oneshot(
            Request::get("/v1/issuances/not-hex")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);

    let missing_id = "a".repeat(64);
    let missing = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/issuances/{missing_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    let saved_id = "b".repeat(64);
    let sample_record = json!({
        "version": 1,
        "proof": { "public_inputs": [] },
        "client_id": "test-google-client",
        "modulus": "A".repeat(342),
        "verified_at": 1_794_873_600_u64,
        "commitment": "0x01",
        "issuer": { "x": "1", "y": "2" },
    });
    std::fs::write(
        private_dir
            .path()
            .join("issuances")
            .join(format!("{saved_id}.json")),
        serde_json::to_vec(&sample_record).unwrap(),
    )
    .unwrap();

    let found = app
        .oneshot(
            Request::get(format!("/v1/issuances/{saved_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(found.status(), StatusCode::OK);
    assert_eq!(json_body(found).await, sample_record);
}

#[test]
fn deployed_issuer_requires_provisioned_google_client_and_key() {
    let private_dir = tempfile::tempdir().unwrap();
    let deployed = || Config {
        public_url: "https://issuer.example".parse().unwrap(),
        wallet_url: "https://wallet.example/email-poc".parse().unwrap(),
        ..test_config(private_dir.path())
    };
    let error = AppState::new(deployed()).err().unwrap().to_string();
    assert!(error.contains("Google client"), "{error}");

    std::fs::write(
        private_dir.path().join("google-client.json"),
        br#"{"web":{"client_id":"id","client_secret":"secret"}}"#,
    )
    .unwrap();
    let error = AppState::new(deployed()).err().unwrap().to_string();
    assert!(error.contains("issuer key"), "{error}");
    assert!(!private_dir.path().join("issuer-key.json").exists());
}
