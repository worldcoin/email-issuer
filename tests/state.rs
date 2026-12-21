use axum::http::StatusCode;
use email_issuer::{
    Config,
    config::{parse_hex_key_32, parse_u64_dec_or_hex},
    requests::{Category, Environment, Operation, Provider, Subject, Subjects},
    services::{
        allowlist::{Allowlist, ResolvedOrganization},
        google::{GoogleClient, GoogleError, GoogleEvidence, canonicalize_google_email},
        issuance::{compute_barrett_redc, inputs},
        issuer::Issuer,
        reservations::{EmailUniqueness, KeyedHashUniqueness, Reservations},
        sessions::{
            EnrollmentStatusView, MAX_ACTIVE_SESSIONS, Sessions, digest, random_field, random_token,
        },
    },
};
use email_poc_runtime::{
    CREDENTIAL_TTL_SECS, CredentialParams, DEFAULT_SCHOOL_SCHEMA, DEFAULT_WORK_SCHEMA, POLICY_ID,
    decode_credential_base64, email_commitment, is_valid_domain,
};
use std::{path::PathBuf, thread, time::Duration};
use zeroize::Zeroizing;

fn sample_subject() -> Subject {
    Subject::parse(&format!("0x{:064x}", 1)).unwrap()
}

fn sample_subjects() -> Subjects {
    Subjects {
        work: Some(sample_subject()),
        school: Some(Subject::parse(&format!("0x{:064x}", 2)).unwrap()),
    }
}

fn valid_config() -> Config {
    Config {
        environment: Environment::Staging,
        listen: "127.0.0.1:4180".parse().unwrap(),
        public_url: "http://localhost:4180".parse().unwrap(),
        return_urls: vec!["http://localhost:4173/email-poc".parse().unwrap()],
        cors_origins: Vec::new(),
        gateway_url: "https://gateway.id-infra.worldcoin.dev/is-valid-root"
            .parse()
            .unwrap(),
        work_schema_id: DEFAULT_WORK_SCHEMA,
        school_schema_id: DEFAULT_SCHOOL_SCHEMA,
        google_client: None,
        issuer_secret_signing_key: None,
        uniqueness_key: None,
        issuance_s3_bucket: None,
        issuance_s3_prefix: String::new(),
        issuance_s3_path_style: false,
        allowlist: Allowlist::from_domains(&["acme.example"], &["stanford.example"]).unwrap(),
        private_dir: PathBuf::from(".private"),
        provekit_cli: PathBuf::from("proof/.tools/bin/provekit-cli"),
        ownership_key: PathBuf::from("artifacts/ownership.pkv"),
        issuance_prover: PathBuf::from("artifacts/issuance.pkp"),
        issuance_verifier: PathBuf::from("artifacts/issuance.pkv"),
    }
}

#[test]
fn enrollment_requires_the_original_secret_and_expires() {
    let mut sessions = Sessions::with_ttl(Duration::from_millis(20));
    let secret = random_token();
    let return_url = "worldid://email-callback".parse().unwrap();
    let (id, _) = sessions
        .create(
            digest(&secret),
            return_url,
            Provider::Google,
            sample_subjects(),
            None,
            Operation::Enroll,
        )
        .unwrap();
    assert!(sessions.authenticate(&id, &secret).is_ok());
    assert_eq!(
        sessions
            .authenticate(&id, &random_token())
            .err()
            .unwrap()
            .status,
        StatusCode::UNAUTHORIZED
    );

    thread::sleep(Duration::from_millis(30));
    assert_eq!(
        sessions.authenticate(&id, &secret).err().unwrap().status,
        StatusCode::NOT_FOUND
    );
    assert!(sessions.is_empty());
}

#[test]
fn handoff_token_expires_and_cannot_be_replayed() {
    let mut sessions = Sessions::with_ttls(Duration::from_secs(60), Duration::from_millis(20));
    let secret = random_token();
    let (id, _) = sessions
        .create(
            digest(&secret),
            "worldid://email-callback".parse().unwrap(),
            Provider::Google,
            sample_subjects(),
            None,
            Operation::Enroll,
        )
        .unwrap();
    let (token, _) = sessions.issue_handoff(&id, &secret).unwrap();
    thread::sleep(Duration::from_millis(30));
    let err = sessions.consume_handoff(&id, &token).err().unwrap();
    assert_eq!(err.code, "handoff_token_expired");
}

#[test]
fn enrollment_capacity_recovers_after_expiry() {
    let mut sessions = Sessions::with_ttl(Duration::from_millis(20));
    let return_url: url::Url = "http://localhost:4173/email-poc".parse().unwrap();
    for _ in 0..MAX_ACTIVE_SESSIONS {
        assert!(
            sessions
                .create(
                    digest(&random_token()),
                    return_url.clone(),
                    Provider::Google,
                    sample_subjects(),
                    None,
                    Operation::Enroll,
                )
                .is_ok()
        );
    }
    let overflow = sessions.create(
        digest(&random_token()),
        return_url.clone(),
        Provider::Google,
        sample_subjects(),
        None,
        Operation::Enroll,
    );
    assert_eq!(
        overflow.err().unwrap().status,
        StatusCode::TOO_MANY_REQUESTS
    );

    thread::sleep(Duration::from_millis(30));
    assert!(
        sessions
            .create(
                digest(&random_token()),
                return_url.clone(),
                Provider::Google,
                sample_subjects(),
                None,
                Operation::Enroll,
            )
            .is_ok()
    );
    assert!(
        sessions
            .create(
                "invalid".into(),
                return_url,
                Provider::Google,
                sample_subjects(),
                None,
                Operation::Enroll,
            )
            .is_err()
    );
}

#[test]
fn in_flight_oauth_exchange_preserves_polling_and_blocks_replay() {
    let mut sessions = Sessions::default();
    let secret = random_token();
    let (id, _) = sessions
        .create(
            digest(&secret),
            "http://localhost:4173/email-poc".parse().unwrap(),
            Provider::Google,
            sample_subjects(),
            None,
            Operation::Enroll,
        )
        .unwrap();

    let (token, _) = sessions.issue_handoff(&id, &secret).unwrap();
    assert!(sessions.issue_handoff(&id, &secret).is_err());

    let (state, cookie) = {
        let attempt = sessions.consume_handoff(&id, &token).unwrap();
        (attempt.state.clone(), attempt.cookie.clone())
    };
    assert!(sessions.consume_handoff(&id, &token).is_err());

    // Unauthenticated callbacks must not consume the pending OAuth attempt.
    assert!(sessions.take_authorizing_attempt(&state, None).is_none());
    assert!(
        sessions
            .take_authorizing_attempt(&state, Some("wrong"))
            .is_none()
    );

    let taken = sessions
        .take_authorizing_attempt(&state, Some(&cookie))
        .expect("matching callback takes attempt");
    assert_eq!(taken.id, id);

    // While token exchange is in flight, polling reports authorizing and replay fails.
    assert!(matches!(
        sessions.status(&id, &secret).unwrap(),
        EnrollmentStatusView::Authorizing { .. }
    ));
    assert!(
        sessions
            .take_authorizing_attempt(&state, Some(&cookie))
            .is_none()
    );
}

/// Runs one enrollment through a completed Google callback. Returns the bearer secret and the
/// callback code that only the receiver of the return redirect sees.
fn ready_enrollment(sessions: &mut Sessions) -> (String, String, String) {
    let secret = random_token();
    let (id, _) = sessions
        .create(
            digest(&secret),
            "http://localhost:4173/email-poc".parse().unwrap(),
            Provider::Google,
            sample_subjects(),
            None,
            Operation::Enroll,
        )
        .unwrap();
    let (token, _) = sessions.issue_handoff(&id, &secret).unwrap();
    let (state, cookie) = {
        let attempt = sessions.consume_handoff(&id, &token).unwrap();
        (attempt.state.clone(), attempt.cookie.clone())
    };
    // The callback presents only the browser's state and cookie, never the bearer.
    let taken = sessions
        .take_authorizing_attempt(&state, Some(&cookie))
        .unwrap();
    let evidence = GoogleEvidence {
        email: "victim@acme.example".into(),
        domain: "acme.example".into(),
        hd: "acme.example".into(),
        token: "token".into(),
        modulus: vec![1],
        verified_at: 1,
    };
    let resolved = ResolvedOrganization {
        category: Category::Work,
        organization: Some("Acme".into()),
    };
    let code = sessions
        .complete_authorization(
            &id,
            evidence,
            taken.attempt.enrollment.clone(),
            resolved,
            65_001,
        )
        .unwrap();
    (id, secret, code.to_string())
}

#[test]
fn challenge_requires_the_callback_code_of_the_same_enrollment() {
    let mut sessions = Sessions::default();
    let (id, secret, code) = ready_enrollment(&mut sessions);
    let (other_id, other_secret, other_code) = ready_enrollment(&mut sessions);

    // The bearer alone sees neither the email nor details derived from it.
    let status = serde_json::to_value(sessions.status(&id, &secret).unwrap()).unwrap();
    assert_eq!(
        status,
        serde_json::json!({ "status": "ready", "operation": "enroll", "expiresAt": status["expiresAt"] })
    );

    // Phishing: the bearer holder never received the redirect, so a missing, guessed, or
    // foreign callback code cannot unlock the challenge.
    for wrong in ["", "x", &random_token(), &other_code] {
        let err = sessions.issue_challenge(&id, &secret, wrong).err().unwrap();
        assert_eq!(err.status, StatusCode::UNAUTHORIZED);
        assert_eq!(err.code, "invalid_callback_code");
    }
    assert!(
        sessions
            .begin_verification(&id, &secret, sample_subject())
            .is_err()
    );
    // The right code still needs the right bearer.
    assert_eq!(
        sessions
            .issue_challenge(&id, &other_secret, &code)
            .err()
            .unwrap()
            .code,
        "invalid_verifier"
    );

    let challenge = sessions.issue_challenge(&id, &secret, &code).unwrap();
    assert_eq!(challenge.category, Category::Work);
    assert_eq!(challenge.organization.as_deref(), Some("Acme"));

    // The code stays valid while the enrollment is ready, so a recoverable proof failure can
    // request a fresh challenge.
    sessions
        .begin_verification(&id, &secret, sample_subject())
        .unwrap();
    sessions.cancel_verification(&id);
    sessions.issue_challenge(&id, &secret, &code).unwrap();

    // Once the enrollment leaves `Ready`, the code is no longer accepted.
    sessions
        .begin_verification(&id, &secret, sample_subject())
        .unwrap();
    sessions.enter_processing(&id).unwrap();
    assert_eq!(
        sessions
            .issue_challenge(&id, &secret, &code)
            .err()
            .unwrap()
            .code,
        "enrollment_not_ready"
    );
    sessions
        .issue_challenge(&other_id, &other_secret, &other_code)
        .unwrap();
}

#[test]
fn wip103_operation_contexts_are_distinct_and_deterministic() {
    let enroll = Operation::Enroll.context_field();
    let renew = Operation::Renew.context_field();
    let reissue = Operation::Reissue.context_field();
    assert_ne!(enroll, renew);
    assert_ne!(enroll, reissue);
    assert_ne!(renew, reissue);
    assert_eq!(enroll, Operation::Enroll.context_field());
}

#[test]
fn allowlist_supports_dual_lists_auto_routing_hd_pinning_and_blocks_gmail() {
    assert!(Allowlist::from_domains(&["gmail.com"], &[]).is_err());
    assert!(Allowlist::from_domains(&[], &["googlemail.com"]).is_err());

    let allowlist = Allowlist::from_json(
        r#"{
            "work": [
                { "domain": "acme.example", "organization": "Acme Corp" },
                { "domain": "hospital.example", "organization": "University Hospital" },
                { "domain": "sub.corp.example", "hd": "corp.example", "organization": "Corp" }
            ],
            "school": [
                { "domain": "stanford.example", "organization": "Stanford" },
                { "domain": "hospital.example", "organization": "Medical School" }
            ]
        }"#,
    )
    .unwrap();

    // Auto-route school-only email even when caller preferred work.
    let school = allowlist
        .resolve("stanford.example", "stanford.example", Some(Category::Work))
        .unwrap();
    assert_eq!(school.category, Category::School);
    assert_eq!(school.organization.as_deref(), Some("Stanford"));

    // Dual-list domain honors preferredCategory.
    let dual_school = allowlist
        .resolve(
            "hospital.example",
            "hospital.example",
            Some(Category::School),
        )
        .unwrap();
    assert_eq!(dual_school.category, Category::School);
    assert_eq!(dual_school.organization.as_deref(), Some("Medical School"));

    let dual_default = allowlist
        .resolve("hospital.example", "hospital.example", None)
        .unwrap();
    assert_eq!(dual_default.category, Category::Work);

    // Pinned `hd` enforces tenant match.
    assert!(
        allowlist
            .resolve("sub.corp.example", "corp.example", None)
            .is_some()
    );
    assert!(
        allowlist
            .resolve("sub.corp.example", "other.example", None)
            .is_none()
    );

    // Unlisted domains and consumer Gmail are rejected.
    assert!(
        allowlist
            .resolve("unknown.example", "unknown.example", None)
            .is_none()
    );
    assert!(allowlist.resolve("gmail.com", "gmail.com", None).is_none());
}

#[test]
fn reservations_enforce_lifecycle_rollback_expiry_and_schema_isolation() {
    let uniqueness = KeyedHashUniqueness::from_key(Zeroizing::new([0x55; 32]));
    let u = uniqueness.evaluate("alice@acme.example").unwrap();
    let sub_a = [1_u8; 32];
    let sub_b = [2_u8; 32];
    let t0 = 1_794_873_600_u64;

    let mut reservations = Reservations::default();

    // Renew/reissue before enroll -> 404 reservation_not_found.
    assert_eq!(
        reservations
            .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Renew, t0)
            .err()
            .unwrap()
            .code,
        "reservation_not_found"
    );
    assert_eq!(
        reservations
            .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Reissue, t0)
            .err()
            .unwrap()
            .code,
        "reservation_not_found"
    );

    // Pending lease blocks concurrent enrollments and rolls back cleanly on failure.
    let failed_lease = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Enroll, t0)
        .unwrap();
    assert_eq!(
        reservations
            .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Enroll, t0)
            .err()
            .unwrap()
            .code,
        "issuance_in_progress"
    );
    assert_eq!(
        reservations
            .begin(u, DEFAULT_WORK_SCHEMA, &sub_b, Operation::Enroll, t0)
            .err()
            .unwrap()
            .code,
        "email_already_claimed"
    );
    reservations.rollback(&failed_lease);
    assert!(reservations.is_empty());

    // Commit enroll for sub_a on work schema.
    let enroll_lease = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Enroll, t0)
        .unwrap();
    assert_eq!(enroll_lease.genesis_issued_at, t0);
    assert_eq!(enroll_lease.expires_at, t0 + CREDENTIAL_TTL_SECS);
    reservations.commit(&enroll_lease);

    // Same email on school schema has an independent namespace.
    let school_lease = reservations
        .begin(u, DEFAULT_SCHOOL_SCHEMA, &sub_b, Operation::Enroll, t0)
        .unwrap();
    reservations.commit(&school_lease);

    // Duplicate enroll on work schema rejects both same and different subjects.
    assert_eq!(
        reservations
            .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Enroll, t0 + 10)
            .err()
            .unwrap()
            .code,
        "email_already_enrolled"
    );
    assert_eq!(
        reservations
            .begin(u, DEFAULT_WORK_SCHEMA, &sub_b, Operation::Enroll, t0 + 10)
            .err()
            .unwrap()
            .code,
        "email_already_claimed"
    );

    // Reissue preserves BOTH genesis_issued_at and expires_at.
    let t1 = t0 + 10_000;
    let reissue_lease = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Reissue, t1)
        .unwrap();
    assert_eq!(reissue_lease.genesis_issued_at, t0);
    assert_eq!(reissue_lease.expires_at, t0 + CREDENTIAL_TTL_SECS);
    reservations.commit(&reissue_lease);

    // Renew rollback restores prior active reservation cleanly.
    let t2 = t0 + 50_000;
    let aborted_renew = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Renew, t2)
        .unwrap();
    assert_eq!(aborted_renew.genesis_issued_at, t0);
    assert_eq!(aborted_renew.expires_at, t2 + CREDENTIAL_TTL_SECS);
    reservations.rollback(&aborted_renew);

    let check_reissue = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Reissue, t2)
        .unwrap();
    assert_eq!(check_reissue.expires_at, t0 + CREDENTIAL_TTL_SECS);
    reservations.commit(&check_reissue);

    // Committed renew preserves genesis_issued_at and extends expires_at.
    let renew_lease = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_a, Operation::Renew, t2)
        .unwrap();
    assert_eq!(renew_lease.genesis_issued_at, t0);
    assert_eq!(renew_lease.expires_at, t2 + CREDENTIAL_TTL_SECS);
    reservations.commit(&renew_lease);

    // After expiry, reservation is purged and sub_b can claim with fresh genesis.
    let t_expired = t2 + CREDENTIAL_TTL_SECS;
    let reassigned = reservations
        .begin(u, DEFAULT_WORK_SCHEMA, &sub_b, Operation::Enroll, t_expired)
        .unwrap();
    assert_eq!(reassigned.genesis_issued_at, t_expired);
    reservations.commit(&reassigned);
}

#[test]
fn subject_validation_enforces_canonical_nonzero_field_elements() {
    let max_valid = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000";
    let modulus = "0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

    let parsed = Subject::parse(&format!("0x{:064x}", 1)).unwrap();
    assert!(!format!("{parsed:?}").contains(&format!("{:064x}", 1)));
    assert!(Subject::parse(&random_field()).is_ok());
    assert!(Subject::parse(max_valid).is_ok());

    for invalid in [
        format!("0x{:064x}", 0),
        modulus.to_owned(),
        "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_owned(),
        format!("0x{:063x}", 1),
        format!("{:064x}", 1),
        "0x000000000000000000000000000000000000000000000000000000000000000A".to_owned(),
    ] {
        assert!(
            Subject::parse(&invalid).is_err(),
            "expected invalid: {invalid}"
        );
    }
}

#[test]
fn config_validation_supports_mobile_schemes_hex_schemas_and_production_guards() {
    assert_eq!(parse_u64_dec_or_hex("65001").unwrap(), 65_001);
    assert_eq!(parse_u64_dec_or_hex("0x2457").unwrap(), 9_303);
    assert_eq!(
        *parse_hex_key_32(&format!("0x{}", "ab".repeat(32))).unwrap(),
        [0xab; 32]
    );
    let hex_err = parse_hex_key_32("zzzz_secret_token")
        .err()
        .unwrap()
        .to_string();
    assert!(!hex_err.contains('z'), "{hex_err}");
    assert!(parse_hex_key_32("abcd").is_err());

    let base = valid_config();
    assert!(base.validate().is_ok());

    for valid_return in [
        "http://127.0.0.1:4173/email-poc",
        "http://[::1]:4173/email-poc",
        "https://wallet.world.org/email-poc",
        "worldid://email-callback",
        "org.world.app://oauth/email",
    ] {
        let cfg = Config {
            return_urls: vec![valid_return.parse().unwrap()],
            ..valid_config()
        };
        assert!(cfg.validate().is_ok(), "expected valid URL: {valid_return}");
    }

    for invalid_return in [
        "http://wallet.world.org/email-poc",
        "https://wallet.world.org/email-poc?foo=bar",
        "https://wallet.world.org/email-poc#frag",
        "https://user:pass@wallet.world.org/email-poc",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "worldid://email-callback?x=1",
    ] {
        let cfg = Config {
            return_urls: vec![invalid_return.parse().unwrap()],
            ..valid_config()
        };
        assert!(
            cfg.validate().is_err(),
            "expected invalid URL: {invalid_return}"
        );
    }

    // Duplicate schema IDs are rejected.
    let dup_schema = Config {
        school_schema_id: DEFAULT_WORK_SCHEMA,
        ..valid_config()
    };
    assert!(dup_schema.validate().is_err());

    let google = Some(GoogleClient {
        client_id: "client-id".into(),
        client_secret: "client-secret".into(),
    });

    // Deployed HTTPS staging refuses missing Google OAuth or auto-generated keys.
    let https_base = Config {
        public_url: "https://staging.email-issuer.example".parse().unwrap(),
        ..valid_config()
    };
    assert!(https_base.validate().is_err());
    assert!(
        Config {
            google_client: google.clone(),
            ..https_base
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            public_url: "https://staging.email-issuer.example".parse().unwrap(),
            google_client: google.clone(),
            issuer_secret_signing_key: Some(Zeroizing::new([1; 32])),
            ..valid_config()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            public_url: "https://staging.email-issuer.example".parse().unwrap(),
            google_client: google.clone(),
            issuer_secret_signing_key: Some(Zeroizing::new([1; 32])),
            uniqueness_key: Some(Zeroizing::new([2; 32])),
            ..valid_config()
        }
        .validate()
        .is_ok()
    );

    // Production additionally requires HTTPS, S3 storage, and a non-empty allowlist.
    let insecure_prod = Config {
        environment: Environment::Production,
        ..valid_config()
    };
    assert!(insecure_prod.validate().is_err());

    let valid_prod = Config {
        environment: Environment::Production,
        public_url: "https://email-issuer.world.org".parse().unwrap(),
        google_client: google,
        issuer_secret_signing_key: Some(Zeroizing::new([1; 32])),
        uniqueness_key: Some(Zeroizing::new([2; 32])),
        issuance_s3_bucket: Some("world-email-issuances-prod".into()),
        return_urls: vec!["https://wallet.world.org/email-poc".parse().unwrap()],
        ..valid_config()
    };
    assert!(valid_prod.validate().is_ok());

    // Production return URLs receive the callback code, so only HTTPS app links are allowed.
    for non_https in [
        "worldid://email-callback",
        "http://localhost:4173/email-poc",
        "http://127.0.0.1:4173/email-poc",
    ] {
        let cfg = Config {
            return_urls: vec![
                "https://wallet.world.org/email-poc".parse().unwrap(),
                non_https.parse().unwrap(),
            ],
            environment: Environment::Production,
            public_url: "https://email-issuer.world.org".parse().unwrap(),
            google_client: valid_prod.google_client.clone(),
            issuer_secret_signing_key: Some(Zeroizing::new([1; 32])),
            uniqueness_key: Some(Zeroizing::new([2; 32])),
            issuance_s3_bucket: Some("world-email-issuances-prod".into()),
            ..valid_config()
        };
        assert!(
            cfg.validate().is_err(),
            "expected production to reject {non_https}"
        );
    }
}

#[test]
fn issuance_inputs_validate_modulus_and_token_format() {
    let mut modulus = vec![0xab; 256];
    modulus[0] = 0xc0;
    let redc = compute_barrett_redc(&modulus).unwrap();
    assert_eq!(redc.len(), 18);

    assert!(compute_barrett_redc(&[0xff; 128]).is_err());
    assert!(compute_barrett_redc(&[0x00; 256]).is_err());

    let issuer = Issuer::from_seed(Zeroizing::new([0x42; 32]));
    let subject = sample_subject();
    let now = 1_794_873_600;
    let issued = issuer
        .issue(
            "alice@acme.example",
            CredentialParams {
                issuer_schema_id: DEFAULT_WORK_SCHEMA,
                subject: subject.as_field(),
                genesis_issued_at: now,
                expires_at: now + CREDENTIAL_TTL_SECS,
                verified_at: now,
            },
        )
        .unwrap();
    let bad_evidence = GoogleEvidence {
        email: "alice@acme.example".into(),
        domain: "acme.example".into(),
        hd: "acme.example".into(),
        token: "not-a-three-part-jwt".into(),
        modulus,
        verified_at: now,
    };
    assert!(
        inputs(
            &issued,
            &bad_evidence,
            [7; 32],
            &sample_subjects(),
            "client",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0x0000000000000000000000000000000000000000000000000000000000000002",
        )
        .is_err()
    );
}

#[test]
fn google_email_policy_applies_policy_v1_and_rejects_consumer_gmail() {
    let (email, domain, hd) = canonicalize_google_email(
        "Alice.Smith+Work@Sub.Workspace.Example",
        Some("Workspace.Example"),
    )
    .unwrap();
    assert_eq!(email, "alice.smith@sub.workspace.example");
    assert_eq!(domain, "sub.workspace.example");
    assert_eq!(hd, "workspace.example");

    // Consumer Gmail is rejected even if `hd` were somehow passed.
    assert_eq!(
        canonicalize_google_email("owner@gmail.com", None),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("owner@gmail.com", Some("gmail.com")),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("owner@googlemail.com", Some("googlemail.com")),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("+tag@acme.example", Some("acme.example")),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("alice@acme.example", None),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("alice@acme.example", Some("")),
        Err(GoogleError::Email)
    );

    for bad_domain in [
        "",
        ".example.com",
        "example.com.",
        "foo..bar.com",
        "-bad.com",
        "bad-.com",
        "foo.-bar.com",
        "UPPER.com",
        &format!("{}.com", "a".repeat(60)),
    ] {
        assert!(
            !is_valid_domain(bad_domain),
            "expected invalid domain: {bad_domain}"
        );
    }
}

#[test]
fn issuer_keeps_its_key_and_emits_base64_json_credential_with_salted_email_commitment() {
    let directory = tempfile::tempdir().unwrap();
    let issuer = Issuer::load_or_create(None, directory.path(), false).unwrap();
    let key = issuer.public_key().clone();
    let reopened = Issuer::load_or_create(None, directory.path(), false).unwrap();
    assert_eq!(&key, reopened.public_key());

    let subject_hex = format!("0x{:064x}", 123);
    let subject = Subject::parse(&subject_hex).unwrap();
    let now = 1_794_873_600;
    let issued = reopened
        .issue(
            "owner.demo@acme.example",
            CredentialParams {
                issuer_schema_id: DEFAULT_WORK_SCHEMA,
                subject: subject.as_field(),
                genesis_issued_at: now,
                expires_at: now + CREDENTIAL_TTL_SECS,
                verified_at: now,
            },
        )
        .unwrap();

    assert_eq!(issued.email, "owner.demo@acme.example");
    assert_eq!(issued.domain, "acme.example");
    assert_eq!(issued.issuer_schema_id, DEFAULT_WORK_SCHEMA);

    let decoded = decode_credential_base64(&issued.credential).unwrap();
    assert_eq!(decoded.sub.to_string(), subject_hex);
    assert_eq!(decoded.issuer_schema_id, DEFAULT_WORK_SCHEMA);
    assert_eq!(decoded.expires_at - decoded.genesis_issued_at, 31_536_000);
    use email_poc_runtime::FieldElement;

    // claims[0] is the commitment recomputed from the result's `email` and `email_salt` alone.
    assert!(issued.email_salt.starts_with("0x") && issued.email_salt.len() == 66);
    let salt: FieldElement = issued.email_salt.parse().unwrap();
    assert_ne!(salt, FieldElement::ZERO);
    assert_eq!(
        decoded.claims[0],
        email_commitment(&issued.email, salt).unwrap()
    );
    assert_eq!(decoded.claims[1], FieldElement::from(now));
    assert_eq!(decoded.claims[2], FieldElement::from(POLICY_ID));
    assert!(
        decoded.claims[3..]
            .iter()
            .all(|claim| *claim == FieldElement::ZERO)
    );

    // No claim carries plaintext email bytes in either byte order.
    let email = issued.email.as_bytes();
    for claim in &decoded.claims {
        let be = claim.to_be_bytes();
        let mut le = be;
        le.reverse();
        for window in email.windows(4) {
            assert!(!be.windows(4).any(|w| w == window));
            assert!(!le.windows(4).any(|w| w == window));
        }
    }

    // Every issuance draws a fresh salt, so the same email commits differently.
    let again = reopened
        .issue(
            "owner.demo@acme.example",
            CredentialParams {
                issuer_schema_id: DEFAULT_WORK_SCHEMA,
                subject: subject.as_field(),
                genesis_issued_at: now,
                expires_at: now + CREDENTIAL_TTL_SECS,
                verified_at: now,
            },
        )
        .unwrap();
    assert_ne!(again.email_salt, issued.email_salt);
    let again = decode_credential_base64(&again.credential).unwrap();
    assert_ne!(again.claims[0], decoded.claims[0]);

    // The schema id alone carries the category; School ID uses the same claim layout.
    let school = reopened
        .issue(
            "owner.demo@stanford.example",
            CredentialParams {
                issuer_schema_id: DEFAULT_SCHOOL_SCHEMA,
                subject: subject.as_field(),
                genesis_issued_at: now,
                expires_at: now + CREDENTIAL_TTL_SECS,
                verified_at: now,
            },
        )
        .unwrap();
    let school_salt: FieldElement = school.email_salt.parse().unwrap();
    let school_credential = decode_credential_base64(&school.credential).unwrap();
    assert_eq!(school_credential.issuer_schema_id, DEFAULT_SCHOOL_SCHEMA);
    assert_eq!(
        school_credential.claims[0],
        email_commitment(&school.email, school_salt).unwrap()
    );
    assert_eq!(school_credential.claims[1..], decoded.claims[1..]);
    assert_eq!(&issued.issuer, &key);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(directory.path().join("issuer-key.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn key_loader_requires_env_when_configured_and_redacts_parse_errors() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("issuer-key.json");
    assert!(Issuer::load_or_create(None, directory.path(), true).is_err());
    assert!(!path.exists());

    let generated = Issuer::load_or_create(None, directory.path(), false).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    let reopened = Issuer::load_or_create(None, directory.path(), false).unwrap();
    assert_eq!(generated.public_key(), reopened.public_key());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(&path, br#""0123456789abcdef""#).unwrap();
    let error = Issuer::load_or_create(None, directory.path(), false)
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("0123456789abcdef"), "{error}");
}
