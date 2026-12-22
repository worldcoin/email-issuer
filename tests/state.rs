use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use email_issuer::{
    Config,
    config::{parse_hex_key_32, parse_u64_dec_or_hex},
    requests::{Category, Environment, Operation},
    services::{
        allowlist::Allowlist,
        evidence::{MAX_EVIDENCE_AGE_SECS, check_statement, route_verified},
        issuer::Issuer,
        reservations::{EmailUniqueness, KeyedHashUniqueness, Reservation, Reservations},
    },
};
use email_poc_runtime::{
    CREDENTIAL_TTL_SECS, CredentialParams, DEFAULT_SCHOOL_SCHEMA, DEFAULT_WORK_SCHEMA,
    EvidenceStatement, FieldElement, POLICY_ID, decode_credential_base64, email_commitment,
    email_digest,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use zeroize::Zeroizing;

const CLIENT_ID: &str = "test-client.apps.googleusercontent.com";
const NOW: u64 = 1_794_873_600;

fn valid_config() -> Config {
    Config {
        environment: Environment::Staging,
        listen: "127.0.0.1:4180".parse().unwrap(),
        public_url: "http://localhost:4180".parse().unwrap(),
        cors_origins: Vec::new(),
        gateway_url: "https://gateway.id-infra.worldcoin.dev/is-valid-root"
            .parse()
            .unwrap(),
        work_schema_id: DEFAULT_WORK_SCHEMA,
        school_schema_id: DEFAULT_SCHOOL_SCHEMA,
        google_client_id: Some(CLIENT_ID.into()),
        google_jwks_url: "https://www.googleapis.com/oauth2/v3/certs"
            .parse()
            .unwrap(),
        issuer_secret_signing_key: None,
        uniqueness_key: None,
        dynamodb_table: None,
        allowlist: Allowlist::from_json(
            r#"{
                "work": [
                    { "domain": "acme.example", "organization": "Acme" },
                    { "domain": "hospital.example", "organization": "University Hospital" },
                    { "domain": "sub.corp.example", "hd": "corp.example" }
                ],
                "school": [
                    { "domain": "stanford.example", "organization": "Stanford" },
                    { "domain": "hospital.example", "organization": "Medical School" }
                ]
            }"#,
        )
        .unwrap(),
        private_dir: PathBuf::from(".private"),
        provekit_cli: PathBuf::from("proof/.tools/bin/provekit-cli"),
        ownership_key: PathBuf::from("artifacts/ownership.pkv"),
        evidence_verifier: PathBuf::from("artifacts/evidence.pkv"),
    }
}

fn statement(domain: &str) -> EvidenceStatement {
    EvidenceStatement {
        modulus: URL_SAFE_NO_PAD.encode([0x80; 256]),
        client_id_hash: hex::encode(Sha256::digest(CLIENT_ID)),
        work_commitment: FieldElement::from(4_u64),
        school_commitment: FieldElement::from(5_u64),
        verified_at: NOW,
        expires_at: NOW + 3600,
        domain: domain.into(),
        hd: domain.into(),
        commitment: FieldElement::from(7_u64),
        digest: FieldElement::from(9_u64),
        replay_tag: FieldElement::from(11_u64),
    }
}

#[test]
fn allowlist_matches_exact_domain_and_hd_pairs_per_list() {
    let allowlist = valid_config().allowlist;
    let categories = |domain: &str, hd: &str| {
        allowlist
            .matches(domain, hd)
            .into_iter()
            .map(|entry| (entry.category, entry.organization))
            .collect::<Vec<_>>()
    };

    assert_eq!(
        categories("stanford.example", "stanford.example"),
        [(Category::School, Some("Stanford".into()))]
    );
    assert_eq!(
        categories("acme.example", "acme.example"),
        [(Category::Work, Some("Acme".into()))]
    );
    assert_eq!(
        categories("hospital.example", "hospital.example"),
        [
            (Category::Work, Some("University Hospital".into())),
            (Category::School, Some("Medical School".into()))
        ]
    );
    // Without an explicit `hd`, an entry accepts only `hd == domain`.
    assert!(categories("acme.example", "other.example").is_empty());
    // An explicit entry admits one alias `hd` and nothing else.
    assert_eq!(categories("sub.corp.example", "corp.example").len(), 1);
    assert!(categories("sub.corp.example", "sub.corp.example").is_empty());
    assert!(categories("unknown.example", "unknown.example").is_empty());

    assert!(
        allowlist
            .find(Category::Work, "stanford.example", "stanford.example")
            .is_none()
    );
    assert!(Allowlist::from_domains(&["gmail.com"], &[]).is_err());
    assert!(Allowlist::from_domains(&[], &["googlemail.com"]).is_err());
}

#[test]
fn verified_routing_selects_only_prepared_slots_and_preserves_existing_categories() {
    let config = valid_config();
    let school = statement("stanford.example");
    let matched =
        route_verified(&config, &school, Operation::Enroll, Some(Category::Work)).unwrap();
    assert_eq!(matched.category, Category::School);
    for operation in [Operation::Renew, Operation::Reissue] {
        assert_eq!(
            route_verified(&config, &school, operation, Some(Category::Work))
                .unwrap_err()
                .code,
            "not_eligible"
        );
        assert_eq!(
            route_verified(&config, &school, operation, None)
                .unwrap_err()
                .code,
            "category_required"
        );
    }
    let mut dual = statement("hospital.example");
    assert_eq!(
        route_verified(&config, &dual, Operation::Enroll, None)
            .unwrap_err()
            .code,
        "category_required"
    );
    for category in [Category::Work, Category::School] {
        assert_eq!(
            route_verified(&config, &dual, Operation::Enroll, Some(category))
                .unwrap()
                .category,
            category
        );
    }
    dual.school_commitment = FieldElement::ZERO;
    assert_eq!(
        route_verified(&config, &dual, Operation::Enroll, None)
            .unwrap()
            .category,
        Category::Work
    );
    dual.hd = "different.example".into();
    assert_eq!(
        route_verified(&config, &dual, Operation::Enroll, None)
            .unwrap_err()
            .code,
        "not_eligible"
    );
}

#[test]
fn check_statement_pins_audience_and_time() {
    let config = valid_config();
    let school = statement("stanford.example");
    let error = |statement: &EvidenceStatement, now: u64| {
        check_statement(&config, statement, now).unwrap_err().code
    };
    let other_client = EvidenceStatement {
        client_id_hash: hex::encode(Sha256::digest("another-client")),
        ..school.clone()
    };
    assert_eq!(error(&other_client, NOW), "invalid_evidence");

    // Evidence older than the window or past the token expiry is rejected; so is a far-future iat.
    assert!(check_statement(&config, &school, NOW + MAX_EVIDENCE_AGE_SECS).is_ok());
    assert_eq!(
        error(&school, NOW + MAX_EVIDENCE_AGE_SECS + 1),
        "evidence_expired"
    );
    let short = EvidenceStatement {
        expires_at: NOW + 5,
        ..school.clone()
    };
    assert_eq!(error(&short, NOW + 5), "evidence_expired");
    assert_eq!(error(&school, NOW - 61), "evidence_not_yet_valid");
}

fn reservation(
    uniqueness: u8,
    schema: u64,
    subject: u8,
    operation: Operation,
    at: u64,
    replay: u8,
) -> Reservation {
    Reservation {
        uniqueness_id: [uniqueness; 32],
        issuer_schema_id: schema,
        subject: [subject; 32],
        operation,
        verified_at: at,
        replay_tag: [replay; 32],
        replay_until: at + MAX_EVIDENCE_AGE_SECS + 1,
    }
}

fn reserve(table: &mut Reservations, request: &Reservation) -> Result<(u64, u64), &'static str> {
    table
        .reserve_and_sign(request, request.verified_at, |genesis, expiry| {
            Ok((genesis, expiry))
        })
        .map_err(|err| err.code)
}

#[tokio::test]
#[ignore = "requires a disposable DynamoDB Local on DYNAMODB_LOCAL_PORT"]
async fn dynamodb_replica_races_and_restart() {
    use aws_sdk_dynamodb::{
        Client,
        config::{BehaviorVersion, Credentials, Region},
        types::{AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType},
    };
    use email_issuer::services::{challenges::PendingChallenge, now, storage::Storage};
    let port: u16 = std::env::var("DYNAMODB_LOCAL_PORT")
        .unwrap()
        .parse()
        .unwrap();
    let table = format!("email-test-{}", rand::random::<u64>());
    let client = || {
        Client::from_conf(
            aws_sdk_dynamodb::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .endpoint_url(format!("http://127.0.0.1:{port}"))
                .region(Region::new("us-east-1"))
                .credentials_provider(Credentials::new("local", "local", None, None, "local"))
                .build(),
        )
    };
    client()
        .create_table()
        .table_name(&table)
        .billing_mode(BillingMode::PayPerRequest)
        .attribute_definitions(
            AttributeDefinition::builder()
                .attribute_name("pk")
                .attribute_type(ScalarAttributeType::S)
                .build()
                .unwrap(),
        )
        .key_schema(
            KeySchemaElement::builder()
                .attribute_name("pk")
                .key_type(KeyType::Hash)
                .build()
                .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let open = || Storage::Dynamo {
        client: client(),
        table: table.clone(),
    };
    let (a, b) = (open(), open());
    a.ready().await.unwrap();
    let at = now();
    let deadline = at + 120;
    let mut pending = PendingChallenge::new(
        Operation::Enroll,
        1,
        statement("acme.example"),
        FieldElement::from(13_u64),
        deadline,
        [1; 32],
    );
    let id = a.create(&pending).await.unwrap();
    let (x, y) = tokio::join!(a.take(&id), b.take(&id));
    assert_ne!(x.is_ok(), y.is_ok());
    let spent = x.or(y).unwrap();
    assert_eq!(spent.nonce, pending.nonce);
    assert_eq!(spent.statement.digest, FieldElement::ZERO);
    pending.expires = at;
    let expired = a.create(&pending).await.unwrap();
    assert!(b.take(&expired).await.is_err());
    let sign = |genesis, expiry| Ok((genesis, expiry));
    let work = reservation(1, 1, 1, Operation::Enroll, at, 1);
    let school = reservation(1, 2, 1, Operation::Enroll, at, 1);
    let (x, y) = tokio::join!(
        a.reserve_and_sign(&work, deadline, sign),
        b.reserve_and_sign(&school, deadline, sign)
    );
    assert_ne!(
        x.is_ok(),
        y.is_ok(),
        "one sign-in across both schemas: {x:?} {y:?}"
    );
    let (winner, mut other) = if x.is_ok() {
        (work, school)
    } else {
        (school, work)
    };
    drop((a, b));
    let reopened = open();
    assert!(reopened.take(&id).await.is_err());
    assert_eq!(
        reopened
            .reserve_and_sign(&other, deadline, sign)
            .await
            .unwrap_err()
            .code,
        "evidence_already_used"
    );
    other.replay_tag = [2; 32];
    reopened
        .reserve_and_sign(&other, deadline, sign)
        .await
        .unwrap();
    let renew = reservation(1, winner.issuer_schema_id, 1, Operation::Renew, at + 1, 3);
    assert_eq!(
        reopened
            .reserve_and_sign(&renew, deadline, sign)
            .await
            .unwrap(),
        (at, at + 1 + CREDENTIAL_TTL_SECS)
    );
    let rival = open();
    let first = reservation(2, 1, 1, Operation::Enroll, at, 4);
    let second = reservation(2, 1, 2, Operation::Enroll, at, 5);
    let (x, y) = tokio::join!(
        reopened.reserve_and_sign(&first, deadline, sign),
        rival.reserve_and_sign(&second, deadline, sign)
    );
    assert_ne!(
        x.is_ok(),
        y.is_ok(),
        "one World ID per reservation: {x:?} {y:?}"
    );
    let mut loser = if x.is_ok() { second } else { first };
    loser.issuer_schema_id = 2;
    rival
        .reserve_and_sign(&loser, deadline, sign)
        .await
        .unwrap();
    client()
        .delete_table()
        .table_name(table)
        .send()
        .await
        .unwrap();
    assert!(reopened.ready().await.is_err());
    assert!(
        reopened
            .reserve_and_sign(&renew, deadline, sign)
            .await
            .is_err()
    );
}

#[test]
fn reservations_enforce_lifecycle_replay_and_schema_isolation() {
    let mut table = Reservations::default();
    let work = DEFAULT_WORK_SCHEMA;
    let school = DEFAULT_SCHOOL_SCHEMA;

    assert_eq!(
        reserve(
            &mut table,
            &reservation(1, work, 1, Operation::Enroll, NOW, 1)
        ),
        Ok((NOW, NOW + CREDENTIAL_TTL_SECS))
    );
    // One sign-in yields one credential, across both schemas.
    assert_eq!(
        reserve(
            &mut table,
            &reservation(2, school, 1, Operation::Enroll, NOW, 1)
        ),
        Err("evidence_already_used")
    );
    // Another World ID cannot take the same address; the same World ID must renew or reissue.
    assert_eq!(
        reserve(
            &mut table,
            &reservation(1, work, 2, Operation::Enroll, NOW, 2)
        ),
        Err("email_already_claimed")
    );
    assert_eq!(
        reserve(
            &mut table,
            &reservation(1, work, 1, Operation::Enroll, NOW, 3)
        ),
        Err("email_already_enrolled")
    );
    // The same address may hold a School ID for the same World ID: schemas are separate.
    assert!(
        reserve(
            &mut table,
            &reservation(1, school, 1, Operation::Enroll, NOW, 4)
        )
        .is_ok()
    );

    // Reissue keeps genesis and expiry; renew keeps genesis and extends expiry.
    let later = NOW + 86_400;
    assert_eq!(
        reserve(
            &mut table,
            &reservation(1, work, 1, Operation::Reissue, later, 5)
        ),
        Ok((NOW, NOW + CREDENTIAL_TTL_SECS))
    );
    assert_eq!(
        reserve(
            &mut table,
            &reservation(1, work, 1, Operation::Renew, later, 6)
        ),
        Ok((NOW, later + CREDENTIAL_TTL_SECS))
    );
    assert_eq!(
        reserve(
            &mut table,
            &reservation(9, work, 1, Operation::Renew, later, 7)
        ),
        Err("reservation_not_found")
    );

    // A failed signature records neither the reservation nor the replay marker.
    let failing = reservation(3, work, 3, Operation::Enroll, NOW, 8);
    let result: Result<(), _> = table.reserve_and_sign(&failing, NOW, |_, _| {
        Err(email_issuer::error::Error::unavailable(
            "signing_failed",
            "x",
        ))
    });
    assert!(result.is_err());
    assert!(reserve(&mut table, &failing).is_ok());

    // A signed token from one second before expiry cannot authorize a reassignment.
    let expiry = later + CREDENTIAL_TTL_SECS;
    table.prune(expiry);
    let stale = reservation(1, work, 2, Operation::Enroll, expiry - 1, 9);
    assert_eq!(
        table
            .reserve_and_sign(&stale, expiry, |_, _| Ok(()))
            .unwrap_err()
            .code,
        "sign_in_again"
    );
    assert!(
        reserve(
            &mut table,
            &reservation(1, work, 2, Operation::Enroll, expiry, 9)
        )
        .is_ok()
    );
}

#[test]
fn prototype_uniqueness_is_a_keyed_hash_of_the_digest() {
    let digest = email_digest("ada@stanford.example").unwrap();
    let first = KeyedHashUniqueness::from_key(Zeroizing::new([1; 32]));
    let second = KeyedHashUniqueness::from_key(Zeroizing::new([2; 32]));
    assert_eq!(
        first.evaluate(digest).unwrap(),
        first.evaluate(digest).unwrap()
    );
    assert_ne!(
        first.evaluate(digest).unwrap(),
        second.evaluate(digest).unwrap()
    );
    let other = email_digest("bob@stanford.example").unwrap();
    assert_ne!(
        first.evaluate(digest).unwrap(),
        first.evaluate(other).unwrap()
    );
}

#[test]
fn config_validation_requires_provisioned_secrets_and_refuses_production() {
    assert_eq!(parse_u64_dec_or_hex("65001").unwrap(), 65_001);
    assert_eq!(parse_u64_dec_or_hex("0x2457").unwrap(), 9_303);
    let hex_err = parse_hex_key_32("zzzz_secret_token")
        .err()
        .unwrap()
        .to_string();
    assert!(!hex_err.contains('z'), "{hex_err}");

    assert!(valid_config().validate().is_ok());
    for (url, valid) in [
        ("http://127.0.0.1:9000/keys", true),
        ("https://keys.example/certs", true),
        ("http://keys.example/certs", false),
    ] {
        let config = Config {
            google_jwks_url: url.parse().unwrap(),
            ..valid_config()
        };
        assert_eq!(config.validate().is_ok(), valid, "{url}");
    }
    assert!(
        Config {
            google_client_id: Some("x".repeat(120)),
            ..valid_config()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            school_schema_id: DEFAULT_WORK_SCHEMA,
            ..valid_config()
        }
        .validate()
        .is_err()
    );

    let https = || Config {
        public_url: "https://staging.email-issuer.example".parse().unwrap(),
        dynamodb_table: Some("test-issuer".into()),
        issuer_secret_signing_key: Some(Zeroizing::new([1; 32])),
        uniqueness_key: Some(Zeroizing::new([2; 32])),
        ..valid_config()
    };
    assert!(https().validate().is_ok());
    assert!(
        Config {
            dynamodb_table: None,
            ..https()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            uniqueness_key: None,
            ..https()
        }
        .validate()
        .is_err()
    );
    assert!(
        Config {
            google_client_id: None,
            ..https()
        }
        .validate()
        .is_err()
    );
    // The prototype HMAC uniqueness must not protect real accounts.
    assert!(
        Config {
            environment: Environment::Production,
            ..https()
        }
        .validate()
        .is_err()
    );
}

#[test]
fn issuer_keeps_its_key_and_signs_the_client_commitment_as_claim_zero() {
    let directory = tempfile::tempdir().unwrap();
    let issuer = Issuer::load_or_create(None, directory.path(), false).unwrap();
    let reopened = Issuer::load_or_create(None, directory.path(), false).unwrap();
    assert_eq!(issuer.public_key(), reopened.public_key());
    assert!(Issuer::load_or_create(None, tempfile::tempdir().unwrap().path(), true).is_err());

    let salt = FieldElement::from(987_u64);
    let commitment = email_commitment("ada@stanford.example", salt).unwrap();
    let params = CredentialParams {
        issuer_schema_id: DEFAULT_SCHOOL_SCHEMA,
        subject: FieldElement::from(123_u64),
        genesis_issued_at: NOW,
        expires_at: NOW + CREDENTIAL_TTL_SECS,
        verified_at: NOW,
    };
    let credential =
        decode_credential_base64(&reopened.issue(commitment, params).unwrap()).unwrap();
    assert!(credential.verify_signature(&credential.issuer).unwrap());
    assert_eq!(credential.issuer_schema_id, DEFAULT_SCHOOL_SCHEMA);
    assert_eq!(credential.issuer_version, 1);
    assert_eq!(credential.claims[0], commitment);
    assert_eq!(credential.claims[1], FieldElement::from(NOW));
    assert_eq!(credential.claims[2], FieldElement::from(POLICY_ID));
    assert!(
        credential.claims[3..]
            .iter()
            .all(|c| *c == FieldElement::ZERO)
    );
    assert_eq!(credential.associated_data_commitment, FieldElement::ZERO);
    assert!(reopened.issue(FieldElement::ZERO, params).is_err());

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
