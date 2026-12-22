use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use email_issuer::{
    AppState, Config, requests::Environment, server::build_router, services::allowlist::Allowlist,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::Arc};
use tower::ServiceExt;

const WALLET_ORIGIN: &str = "http://localhost:4173";

async fn test_app(with_google: bool, with_allowlist: bool) -> (tempfile::TempDir, axum::Router) {
    let private_dir = tempfile::tempdir().unwrap();
    let allowlist = if with_allowlist {
        Allowlist::from_domains(
            &["acme.example", "hospital.example"],
            &["stanford.example", "hospital.example"],
        )
        .unwrap()
    } else {
        Allowlist::default()
    };
    let config = Config {
        environment: Environment::Staging,
        listen: "127.0.0.1:4180".parse().unwrap(),
        public_url: "http://localhost:4180".parse().unwrap(),
        cors_origins: vec![WALLET_ORIGIN.parse().unwrap()],
        gateway_url: "http://localhost:4188/is-valid-root".parse().unwrap(),
        work_schema_id: 65_001,
        school_schema_id: 65_002,
        google_client_id: with_google.then(|| "test-google-client".into()),
        google_jwks_url: "http://127.0.0.1:9/keys".parse().unwrap(),
        issuer_secret_signing_key: None,
        uniqueness_key: None,
        dynamodb_table: None,
        allowlist,
        private_dir: private_dir.path().to_path_buf(),
        provekit_cli: PathBuf::from("proof/.tools/bin/provekit-cli"),
        ownership_key: PathBuf::from("artifacts/ownership.pkv"),
        evidence_verifier: PathBuf::from("artifacts/evidence.pkv"),
    };
    let state = Arc::new(AppState::new(config).await.unwrap());
    (private_dir, build_router(state))
}

async fn send(app: &axum::Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn post(path: &str, body: Value) -> Request<Body> {
    Request::post(path)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn probes_ready_and_metadata_report_configuration() {
    let (_dir, disabled) = test_app(false, true).await;
    let probe = disabled
        .clone()
        .oneshot(Request::get("/alive").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(probe.status(), StatusCode::OK);
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ] {
        assert_eq!(probe.headers().get(name).unwrap(), value);
    }
    let (status, body) = send(
        &disabled,
        Request::get("/ready").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "not_ready");

    let (_dir, empty) = test_app(true, false).await;
    let (status, _) = send(&empty, Request::get("/ready").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let (_dir, app) = test_app(true, true).await;
    let (status, body) = send(&app, Request::get("/ready").body(Body::empty()).unwrap()).await;
    assert_eq!(
        (status, body["status"].as_str()),
        (StatusCode::OK, Some("ready"))
    );

    let (_, meta) = send(
        &app,
        Request::get("/v1/issuer").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(meta["deployment"], "http://localhost:4180");
    assert_eq!(meta["schemas"], json!({ "work": 65_001, "school": 65_002 }));
    assert_eq!(meta["googleClientId"], "test-google-client");
    assert_eq!(meta["maxEvidenceAgeSeconds"], 300);
    assert_eq!(meta["uniqueness"], "prototype-issuer-hmac");
    assert!(meta["issuer"]["x"].is_string());

    // The old server OAuth and session routes are gone.
    for path in [
        "/v1/eligibility",
        "/v1/enrollments",
        "/v1/google/callback",
        "/v1/issuances/abc",
    ] {
        let (status, _) = send(&app, post(path, json!({}))).await;
        assert!(
            status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
            "{path}: {status}"
        );
    }
}

#[tokio::test]
async fn challenges_require_evidence_and_reject_client_routing_assertions() {
    let (_dir, app) = test_app(true, true).await;
    let evidence = json!({
        "public_inputs": [],
        "whir_r1cs_proof": { "narg_string": "AAAA", "hints": "AAAA" },
    });
    for body in [
        json!({"issuerSchemaId": 65_001, "evidenceDigest": "ab".repeat(32)}),
        json!({"evidence": evidence, "domain": "acme.example", "hd": "acme.example"}),
        json!({"evidence": evidence, "issuerSchemaId": 65_002}),
    ] {
        let (status, _) = send(&app, post("/v1/challenges", body)).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (status, body) = send(&app, post("/v1/challenges", json!({"evidence": evidence}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "invalid_evidence");
}

#[tokio::test]
async fn unapproved_browser_origins_are_rejected() {
    let (_dir, app) = test_app(true, true).await;
    let mut request = Request::get("/v1/issuer").body(Body::empty()).unwrap();
    request
        .headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    let (status, body) = send(&app, request).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_origin"))
    );

    let mut allowed = Request::get("/v1/issuer").body(Body::empty()).unwrap();
    allowed
        .headers_mut()
        .insert(header::ORIGIN, WALLET_ORIGIN.parse().unwrap());
    assert_eq!(send(&app, allowed).await.0, StatusCode::OK);
}
