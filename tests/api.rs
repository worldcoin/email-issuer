use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use email_issuer::{
    AppState, Config,
    requests::Environment,
    server::build_router,
    services::{
        allowlist::Allowlist,
        google::GoogleClient,
        sessions::{digest, random_token},
    },
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;
use url::Url;

const WALLET_URL: &str = "http://localhost:4173/email-poc";
const MOBILE_RETURN_URL: &str = "worldid://email-callback";
const WALLET_ORIGIN: &str = "http://localhost:4173";
const PUBLIC_URL: &str = "http://localhost:4180";

async fn test_app(with_google: bool, with_allowlist: bool) -> (tempfile::TempDir, axum::Router) {
    let private_dir = tempfile::tempdir().unwrap();
    let allowlist = if with_allowlist {
        Allowlist::from_domains(&["acme.example"], &["stanford.example"]).unwrap()
    } else {
        Allowlist::default()
    };

    let config = Config {
        environment: Environment::Staging,
        listen: "127.0.0.1:4180".parse().unwrap(),
        public_url: PUBLIC_URL.parse().unwrap(),
        return_urls: vec![
            WALLET_URL.parse().unwrap(),
            MOBILE_RETURN_URL.parse().unwrap(),
        ],
        cors_origins: Vec::new(),
        gateway_url: "http://localhost:4188/is-valid-root".parse().unwrap(),
        work_schema_id: 65_001,
        school_schema_id: 65_002,
        google_client: with_google.then(|| GoogleClient {
            client_id: "test-google-client".into(),
            client_secret: "test-google-secret".into(),
        }),
        issuer_secret_signing_key: None,
        uniqueness_key: None,
        reservations_table: None,
        issuance_s3_bucket: None,
        issuance_s3_prefix: String::new(),
        issuance_s3_path_style: false,
        allowlist,
        private_dir: private_dir.path().to_path_buf(),
        provekit_cli: PathBuf::from("proof/.tools/bin/provekit-cli"),
        ownership_key: PathBuf::from("artifacts/ownership.pkv"),
        issuance_prover: PathBuf::from("artifacts/issuance.pkp"),
        issuance_verifier: PathBuf::from("artifacts/issuance.pkv"),
    };
    let state = Arc::new(AppState::new(config).await.unwrap());
    (private_dir, build_router(state))
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn probes_and_metadata_report_configuration_and_security_headers() {
    let (_dir_disabled, disabled_app) = test_app(false, false).await;
    let probe = disabled_app
        .clone()
        .oneshot(Request::get("/alive").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::OK);
    assert_eq!(
        probe.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        probe.headers().get(header::REFERRER_POLICY).unwrap(),
        "no-referrer"
    );
    assert_eq!(
        probe.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(
        probe.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );

    let not_ready = disabled_app
        .clone()
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let not_ready_body = json_body(not_ready).await;
    assert_eq!(not_ready_body["error"], "not_ready");
    assert_eq!(not_ready_body["retryable"], true);
    assert!(not_ready_body["message"].is_string());

    let (_dir_empty_allowlist, empty_allowlist_app) = test_app(true, false).await;
    let empty_ready = empty_allowlist_app
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(empty_ready.status(), StatusCode::SERVICE_UNAVAILABLE);

    let disabled_meta = json_body(
        disabled_app
            .clone()
            .oneshot(Request::get("/v1/issuer").body(Body::empty()).unwrap())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(disabled_meta["enabled"], false);
    assert_eq!(disabled_meta["environment"], "staging");
    assert_eq!(disabled_meta["schemas"]["work"], 65_001);
    assert_eq!(disabled_meta["schemas"]["school"], 65_002);
    assert_eq!(disabled_meta["policyVersion"], 1);
    assert_eq!(disabled_meta["credentialTtlSeconds"], 31_536_000);
    assert_eq!(disabled_meta["providers"], json!(["google"]));
    assert!(disabled_meta["googleClientId"].is_null());

    // Enrollment fails with structured 503 when Google OAuth credentials are absent.
    let unavailable = disabled_app
        .oneshot(
            Request::post("/v1/enrollments")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "returnUrl": MOBILE_RETURN_URL,
                        "codeChallenge": digest(&random_token()),
                        "subjects": { "work": format!("0x{:064x}", 1) },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    let unavailable_body = json_body(unavailable).await;
    assert_eq!(unavailable_body["error"], "provider_not_configured");
    assert_eq!(unavailable_body["retryable"], true);

    let (_dir_enabled, enabled_app) = test_app(true, true).await;
    let ready = enabled_app
        .clone()
        .oneshot(Request::get("/ready").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(json_body(ready).await["status"], "ready");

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
async fn single_use_handoff_supports_mobile_custom_scheme_without_origin_header() {
    let (_dir, app) = test_app(true, true).await;
    let verifier = random_token();
    let work_subject = format!("0x{:064x}", 7);
    let school_subject = format!("0x{:064x}", 8);

    // Unapproved browser origins are still blocked by middleware when Origin is present.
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
    assert_eq!(json_body(bad_origin).await["error"], "invalid_origin");

    // Unlisted return URLs are rejected.
    let bad_return = app
        .clone()
        .oneshot(
            Request::post("/v1/enrollments")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "returnUrl": "https://evil.example/cb",
                        "codeChallenge": digest(&verifier),
                        "subjects": { "work": work_subject },
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_return.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(bad_return).await["error"], "invalid_return_url");

    // Native mobile call: no Origin header, custom URI scheme returnUrl, dual subjects.
    let created_res = app
        .clone()
        .oneshot(
            Request::post("/v1/enrollments")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "provider": "google",
                        "returnUrl": MOBILE_RETURN_URL,
                        "codeChallenge": digest(&verifier),
                        "subjects": {
                            "work": work_subject,
                            "school": school_subject,
                        },
                        "preferredCategory": "school",
                        "operation": "enroll",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_res.status(), StatusCode::CREATED);
    let created = json_body(created_res).await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(created["expiresAt"].as_str().unwrap().ends_with('Z'));
    let authorize_path = Url::parse(created["authorizeUrl"].as_str().unwrap())
        .unwrap()
        .path()
        .to_owned();

    // POST /authorize requires Bearer verifier (no Origin needed!).
    let unauth = app
        .clone()
        .oneshot(Request::post(&authorize_path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json_body(unauth).await["error"], "missing_authorization");

    let authorize_res = app
        .clone()
        .oneshot(
            Request::post(&authorize_path)
                .header(header::AUTHORIZATION, format!("Bearer {verifier}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorize_res.status(), StatusCode::OK);
    let authorize_body = json_body(authorize_res).await;
    assert!(authorize_body["expiresAt"].as_str().unwrap().ends_with('Z'));
    let handoff_url = Url::parse(authorize_body["authorizationUrl"].as_str().unwrap()).unwrap();
    let start_uri = format!(
        "{}?{}",
        handoff_url.path(),
        handoff_url.query().unwrap_or("")
    );

    // Second POST /authorize on the same enrollment is rejected.
    let duplicate_auth = app
        .clone()
        .oneshot(
            Request::post(&authorize_path)
                .header(header::AUTHORIZATION, format!("Bearer {verifier}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_auth.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(duplicate_auth).await["error"],
        "authorization_already_started"
    );

    // Wrong handoff token fails with 401 without consuming the real token.
    let wrong_token = app
        .clone()
        .oneshot(
            Request::get(format!("{}?token={}", handoff_url.path(), random_token()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_token.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(wrong_token).await["error"],
        "invalid_handoff_token"
    );

    // Valid handoff URL redirects 303 to Google OAuth and sets HttpOnly SameSite=Lax cookie.
    let start_res = app
        .clone()
        .oneshot(Request::get(&start_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(start_res.status(), StatusCode::SEE_OTHER);
    let location = Url::parse(
        start_res
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let set_cookie = start_res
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

    // Replaying the same single-use handoff URL is rejected.
    let replay_start = app
        .clone()
        .oneshot(Request::get(&start_uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(replay_start.status(), StatusCode::UNAUTHORIZED);

    // Callback without state redirects to default return URL with structured error query.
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
        "http://localhost:4173/email-poc?provider=google&status=failed&error=invalid_oauth_state"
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
        "http://localhost:4173/email-poc?provider=google&status=failed&error=invalid_oauth_state"
    );

    // User cancellation redirects to THIS enrollment's custom scheme returnUrl!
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
        "worldid://email-callback?provider=google&status=cancelled"
    );

    // Polling GET /v1/enrollments/{id} exposes the failed/cancelled status cleanly.
    let after_cancel = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/enrollments/{id}"))
                .header(header::AUTHORIZATION, format!("Bearer {verifier}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_cancel.status(), StatusCode::OK);
    let cancel_body = json_body(after_cancel).await;
    assert_eq!(cancel_body["status"], "failed");
    assert_eq!(cancel_body["error"], "oauth_cancelled");

    // Browser CORS allows configured http/https returnUrl origin.
    let web_preflight = app
        .oneshot(
            Request::get("/v1/issuer")
                .header(header::ORIGIN, WALLET_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(web_preflight.status(), StatusCode::OK);
    assert_eq!(
        web_preflight
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        WALLET_ORIGIN
    );
}

#[tokio::test]
async fn issuance_record_endpoint_validates_id_and_sets_immutable_cache_headers() {
    let (private_dir, app) = test_app(true, true).await;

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
    assert_eq!(json_body(malformed).await["error"], "invalid_issuance_id");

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
    assert_eq!(json_body(missing).await["error"], "issuance_not_found");

    let saved_id = "b".repeat(64);
    let sample_record = json!({
        "version": 2,
        "proof": { "public_inputs": [] },
        "clientId": "test-google-client",
        "modulus": "A".repeat(342),
        "verifiedAt": 1_794_873_600_u64,
        "issuerSchemaId": 65_001_u64,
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
    assert_eq!(
        found.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(json_body(found).await, sample_record);
}
