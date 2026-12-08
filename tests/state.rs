use axum::http::StatusCode;
use email_issuer::{
    Config,
    requests::Subject,
    services::{
        google::{GoogleError, GoogleEvidence, canonicalize_google_email, is_valid_domain},
        issuance::{compute_barrett_redc, inputs},
        issuer::Issuer,
        sessions::{MAX_ACTIVE_SESSIONS, Sessions, digest, random_field, random_token},
    },
};
use std::{path::PathBuf, thread, time::Duration};

fn sample_subject() -> Subject {
    Subject::parse(&format!("0x{:064x}", 1)).unwrap()
}

fn valid_config() -> Config {
    Config {
        listen: "127.0.0.1:4180".parse().unwrap(),
        public_url: "http://localhost:4180".parse().unwrap(),
        wallet_url: "http://localhost:4173/email-poc".parse().unwrap(),
        gateway_url: "https://gateway.id-infra.worldcoin.dev/is-valid-root"
            .parse()
            .unwrap(),
        private_dir: PathBuf::from(".private"),
        issuer_key: PathBuf::from(".private/issuer-key.json"),
        google_client: PathBuf::from(".private/google-client.json"),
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
    let id = sessions.create(digest(&secret), sample_subject()).unwrap();
    assert!(sessions.authenticate(&id, &secret).is_ok());
    assert!(sessions.authenticate(&id, &random_token()).is_err());

    thread::sleep(Duration::from_millis(30));
    assert!(sessions.authenticate(&id, &secret).is_err());
    assert!(sessions.is_empty());
}

#[test]
fn enrollment_capacity_recovers_after_expiry() {
    let mut sessions = Sessions::with_ttl(Duration::from_millis(20));
    for _ in 0..MAX_ACTIVE_SESSIONS {
        assert!(
            sessions
                .create(digest(&random_token()), sample_subject())
                .is_ok()
        );
    }
    let overflow = sessions.create(digest(&random_token()), sample_subject());
    assert_eq!(overflow.unwrap_err().0, StatusCode::TOO_MANY_REQUESTS);

    thread::sleep(Duration::from_millis(30));
    assert!(
        sessions
            .create(digest(&random_token()), sample_subject())
            .is_ok()
    );
    assert!(sessions.create("invalid".into(), sample_subject()).is_err());
}

#[test]
fn in_flight_oauth_exchange_preserves_polling_and_blocks_replay() {
    let mut sessions = Sessions::default();
    let secret = random_token();
    let id = sessions.create(digest(&secret), sample_subject()).unwrap();

    let (state, cookie) = {
        let attempt = sessions.begin_authorization(&id, &secret).unwrap();
        (attempt.state.clone(), attempt.cookie.clone())
    };
    assert!(sessions.begin_authorization(&id, &secret).is_err());

    // Unauthenticated callbacks must not consume the pending OAuth attempt.
    assert!(sessions.take_authorizing_attempt(&state, None).is_none());
    assert!(
        sessions
            .take_authorizing_attempt(&state, Some("wrong"))
            .is_none()
    );

    let (taken_id, _attempt) = sessions
        .take_authorizing_attempt(&state, Some(&cookie))
        .expect("matching callback takes attempt");
    assert_eq!(taken_id, id);

    // While token exchange is in flight, wallet polling still succeeds (`ready: false`)
    // and duplicate callbacks cannot take the attempt again.
    assert!(!sessions.is_ready(&id, &secret).unwrap());
    assert!(
        sessions
            .take_authorizing_attempt(&state, Some(&cookie))
            .is_none()
    );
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
fn config_validation_accepts_https_and_loopback_only() {
    let base = valid_config();
    assert!(base.validate().is_ok());

    for valid_wallet in [
        "http://127.0.0.1:4173/email-poc",
        "http://[::1]:4173/email-poc",
        "https://wallet.world.org/email-poc",
    ] {
        let cfg = Config {
            wallet_url: valid_wallet.parse().unwrap(),
            ..valid_config()
        };
        assert!(cfg.validate().is_ok(), "expected valid URL: {valid_wallet}");
    }

    for invalid_wallet in [
        "http://wallet.world.org/email-poc",
        "https://wallet.world.org/email-poc?foo=bar",
        "https://wallet.world.org/email-poc#frag",
        "https://user:pass@wallet.world.org/email-poc",
    ] {
        let cfg = Config {
            wallet_url: invalid_wallet.parse().unwrap(),
            ..valid_config()
        };
        assert!(
            cfg.validate().is_err(),
            "expected invalid URL: {invalid_wallet}"
        );
    }

    let non_origin_public = Config {
        public_url: "https://issuer.world.org/subpath".parse().unwrap(),
        ..valid_config()
    };
    assert!(non_origin_public.validate().is_err());

    for invalid_gateway in [
        "http://gateway.world.org/is-valid-root",
        "https://gateway.world.org/is-valid-root?root=1",
        "https://user:pass@gateway.world.org/is-valid-root",
    ] {
        let cfg = Config {
            gateway_url: invalid_gateway.parse().unwrap(),
            ..valid_config()
        };
        assert!(
            cfg.validate().is_err(),
            "expected invalid gateway URL: {invalid_gateway}"
        );
    }
}

#[test]
fn issuance_inputs_validate_modulus_and_token_format() {
    let mut modulus = vec![0xab; 256];
    modulus[0] = 0xc0;
    let redc = compute_barrett_redc(&modulus).unwrap();
    assert_eq!(redc.len(), 18);

    let short_modulus = vec![0xff; 128];
    assert!(compute_barrett_redc(&short_modulus).is_err());
    let leading_zero = vec![0x00; 256];
    assert!(compute_barrett_redc(&leading_zero).is_err());

    let directory = tempfile::tempdir().unwrap();
    let issuer = Issuer::load(&directory.path().join("issuer-key.json"), true).unwrap();
    let subject = sample_subject();
    let issued = issuer
        .issue("alice@gmail.com", &subject, 1_794_873_600)
        .unwrap();
    let bad_evidence = GoogleEvidence {
        email: "alice@gmail.com".into(),
        token: "not-a-three-part-jwt".into(),
        modulus,
        verified_at: 1_794_873_600,
    };
    assert!(
        inputs(
            &issued.credential,
            &bad_evidence,
            [7; 32],
            "client",
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0x0000000000000000000000000000000000000000000000000000000000000002",
        )
        .is_err()
    );
}

#[test]
fn google_email_policy_normalizes_domains_and_checks_workspace_authority() {
    assert_eq!(
        canonicalize_google_email("Owner+Tag@GMAIL.COM", None).unwrap(),
        "Owner+Tag@gmail.com"
    );
    assert_eq!(
        canonicalize_google_email("Alice@Sub.Workspace.Example", Some("workspace.example"))
            .unwrap(),
        "Alice@sub.workspace.example"
    );

    assert_eq!(
        canonicalize_google_email("alice@external.example", None),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("alice@external.example", Some("")),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email("two@@gmail.com", None),
        Err(GoogleError::Email)
    );
    assert_eq!(
        canonicalize_google_email(&format!("{}@gmail.com", "a".repeat(87)), None),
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
fn issuer_keeps_its_key_and_preserves_the_signed_credential() {
    let directory = tempfile::tempdir().unwrap();
    let issuer = Issuer::load(&directory.path().join("issuer-key.json"), true).unwrap();
    let key = issuer.public_key().clone();
    let reopened = Issuer::load(&directory.path().join("issuer-key.json"), true).unwrap();
    assert_eq!(&key, reopened.public_key());

    let subject_hex = format!("0x{:064x}", 123);
    let subject = Subject::parse(&subject_hex).unwrap();
    let issued = reopened
        .issue("Owner+demo@gmail.com", &subject, 1_794_873_600)
        .unwrap();
    let issued_json = serde_json::to_value(&issued).unwrap();

    assert_eq!(issued_json["email"], "Owner+demo@gmail.com");
    assert_eq!(issued_json["domain"], "gmail.com");
    assert_eq!(issued_json["environment"], "staging");

    let signed: serde_json::Value =
        serde_json::from_str(issued_json["credential"].as_str().unwrap()).unwrap();
    assert_eq!(signed["sub"], subject_hex);
    assert_eq!(
        signed["expires_at"].as_u64().unwrap() - signed["genesis_issued_at"].as_u64().unwrap(),
        86_400
    );
    assert!(signed["id"].as_u64().is_some());
    assert_eq!(&issued.credential.issuer, &key);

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
fn deployed_issuer_refuses_to_generate_a_missing_key() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("issuer-key.json");
    assert!(Issuer::load(&path, false).is_err());
    assert!(!path.exists());

    let generated = Issuer::load(&path, true).unwrap();
    let provisioned = Issuer::load(&path, false).unwrap();
    assert_eq!(generated.public_key(), provisioned.public_key());

    std::fs::write(&path, br#""0123456789abcdef""#).unwrap();
    let error = Issuer::load(&path, false).err().unwrap().to_string();
    assert!(!error.contains("0123456789abcdef"), "{error}");
}
