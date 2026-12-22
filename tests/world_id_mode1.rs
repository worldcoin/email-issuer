//! Checks that email credentials from this issuer satisfy the World ID 4.0 Uniqueness Proof
//! ("Mode 1"): the pinned protocol's Noir OPRF Nullifier Proof circuit (UNAUDITED port of
//! `circom/main/OPRFNullifierProof.circom`), proved and verified with the pinned `provekit-cli`.
//!
//! The account and OPRF inputs come from the protocol's own `Prover.toml` fixture, which its
//! `oprf_fixtures.rs` builds with a fixture OPRF key standing in for the OPRF nodes. They do not
//! depend on the Credential, so only the Credential inputs are replaced with an issued credential
//! bound to the fixture's World ID (leaf index).

use email_issuer::services::issuer::Issuer;
use email_poc_runtime::{
    CREDENTIAL_TTL_SECS, CredentialParams, DEFAULT_SCHOOL_SCHEMA, DEFAULT_WORK_SCHEMA,
    EdDSAPrivateKey, FieldElement, decode_credential_base64, email_commitment,
};
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};
use toml::{Table, Value};
use world_id_primitives::Credential;
use zeroize::Zeroizing;

const ISSUER_SEED: [u8; 32] = [0x42; 32];
const SUB_BLINDING_FACTOR: u64 = 123_456_789;
/// Before the fixture's `current_timestamp` (1783446000), so the credential has not expired.
const VERIFIED_AT: u64 = 1_783_000_000;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn circuit_dir() -> PathBuf {
    root().join("proof/.tools/world-id-protocol/crates/proof/noir/oprf-nullifier-proof")
}

fn provekit_cli() -> PathBuf {
    let cli = root().join("proof/.tools/bin/provekit-cli");
    assert!(
        cli.exists(),
        "{} is missing; run `bun run setup:tools`",
        cli.display()
    );
    cli
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(provekit_cli())
        .args(args)
        .output()
        .expect("provekit-cli runs")
}

/// The circuit's prover and verifier keys, compiled once per test run.
fn keys() -> &'static (tempfile::TempDir, PathBuf, PathBuf) {
    static KEYS: OnceLock<(tempfile::TempDir, PathBuf, PathBuf)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let pkp = dir.path().join("oprf_nullifier_proof.pkp");
        let pkv = dir.path().join("oprf_nullifier_proof.pkv");
        let output = run(&[
            "prepare",
            circuit_dir().to_str().unwrap(),
            "--target-dir",
            dir.path().join("target").to_str().unwrap(),
            "--pkp",
            pkp.to_str().unwrap(),
            "--pkv",
            pkv.to_str().unwrap(),
        ]);
        assert!(
            output.status.success(),
            "provekit-cli prepare failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (dir, pkp, pkv)
    })
}

fn protocol_fixture() -> Table {
    let text = std::fs::read_to_string(circuit_dir().join("Prover.toml")).unwrap();
    toml::from_str(&text).unwrap()
}

fn fixture_leaf_index(fixture: &Table) -> u64 {
    fixture["account"]["leaf_index"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// Issues an email credential through the issuer to the fixture's World ID and decodes it as a
/// wallet would.
fn issue(issuer_schema_id: u64) -> Credential {
    let leaf_index = fixture_leaf_index(&protocol_fixture());
    let commitment = email_commitment("alice@acme.example", FieldElement::from(7_u64)).unwrap();
    let issued = Issuer::from_seed(Zeroizing::new(ISSUER_SEED))
        .issue(
            commitment,
            CredentialParams {
                issuer_schema_id,
                subject: Credential::compute_sub(leaf_index, SUB_BLINDING_FACTOR.into()),
                genesis_issued_at: VERIFIED_AT,
                expires_at: VERIFIED_AT + CREDENTIAL_TTL_SECS,
                verified_at: VERIFIED_AT,
            },
        )
        .unwrap();
    decode_credential_base64(&issued).unwrap()
}

fn string(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

/// The fixture inputs with `credential`'s inputs, for a verifier requesting `issuer_schema_id`
/// from the issuer's key.
fn mode1_inputs(credential: &Credential, issuer_schema_id: u64) -> Table {
    let issuer_pk = EdDSAPrivateKey::from_bytes(ISSUER_SEED).public().pk;
    let signature = credential.signature.as_ref().expect("signed credential");
    let mut sig = Table::new();
    sig.insert("s".into(), string(signature.s));
    sig.insert(
        "r".into(),
        Value::Array(vec![string(signature.r.x), string(signature.r.y)]),
    );
    let mut inputs = Table::new();
    inputs.insert(
        "claims".into(),
        Value::Array(credential.claims.iter().map(string).collect()),
    );
    inputs.insert(
        "associated_data_hash".into(),
        string(credential.associated_data_commitment),
    );
    inputs.insert(
        "genesis_issued_at".into(),
        string(credential.genesis_issued_at),
    );
    inputs.insert("expires_at".into(), string(credential.expires_at));
    inputs.insert("sub_blinding_factor".into(), string(SUB_BLINDING_FACTOR));
    inputs.insert("id".into(), string(credential.id));
    inputs.insert("sig".into(), Value::Table(sig));

    let mut cred_pk = Table::new();
    cred_pk.insert("x".into(), string(issuer_pk.x));
    cred_pk.insert("y".into(), string(issuer_pk.y));

    let mut fixture = protocol_fixture();
    fixture.insert("issuer_schema_id".into(), string(issuer_schema_id));
    fixture.insert("cred_pk".into(), Value::Table(cred_pk));
    fixture.insert("issuer_version".into(), string(credential.issuer_version));
    fixture.insert("credential".into(), Value::Table(inputs));
    fixture
}

/// Proves `inputs`, verifies the proof, and returns its public inputs as `provekit-cli` shows
/// them; `Err` with the prover's output if the inputs do not satisfy the circuit.
fn prove(inputs: &Table) -> Result<String, String> {
    let (_, pkp, pkv) = keys();
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("Prover.toml");
    let proof = dir.path().join("proof.np");
    std::fs::write(&input, toml::to_string(inputs).unwrap()).unwrap();
    let output = run(&[
        "prove",
        "--prover",
        pkp.to_str().unwrap(),
        "--input",
        input.to_str().unwrap(),
        "--out",
        proof.to_str().unwrap(),
    ]);
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    Ok(verify(pkv, &proof))
}

fn verify(pkv: &Path, proof: &Path) -> String {
    let (pkv, proof) = (pkv.to_str().unwrap(), proof.to_str().unwrap());
    let output = run(&["verify", "--verifier", pkv, "--proof", proof]);
    assert!(
        output.status.success(),
        "provekit-cli verify failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run(&["show-inputs", pkv, proof]);
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The value of the public input `name` in `show-inputs` output.
fn public_input<'a>(shown: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name}: ");
    shown
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no public input {name} in:\n{shown}"))
}

fn assert_rejected(inputs: &Table) {
    let stderr = prove(inputs).expect_err("the circuit must reject the inputs");
    // A witness that fails a constraint, not inputs that do not match the circuit's ABI.
    assert!(
        stderr.contains("Failed assertion"),
        "unexpected prover error:\n{stderr}"
    );
}

#[test]
fn issued_credentials_satisfy_the_mode1_nullifier_proof() {
    let fixture = protocol_fixture();
    for schema in [DEFAULT_WORK_SCHEMA, DEFAULT_SCHOOL_SCHEMA] {
        let credential = issue(schema);
        // The layout this test pins: the circuit reads every claim and the associated data hash.
        assert_eq!(credential.claims.len(), 15);
        assert!(
            credential.claims[3..]
                .iter()
                .all(|c| *c == FieldElement::ZERO)
        );
        assert_eq!(credential.associated_data_commitment, FieldElement::ZERO);

        let shown = prove(&mode1_inputs(&credential, schema)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(public_input(&shown, "issuer_schema_id"), schema.to_string());
        let issuer_pk = EdDSAPrivateKey::from_bytes(ISSUER_SEED).public().pk;
        assert!(shown.contains(&issuer_pk.x.to_string()));
        assert!(shown.contains(&issuer_pk.y.to_string()));
        // The nullifier depends only on the World ID, RP and action, so it is the fixture's.
        assert_eq!(
            public_input(&shown, "return"),
            "382023449302451689820058732184955704061094725219916843543873533324687804555"
        );
        assert_eq!(
            public_input(&shown, "rp_id"),
            fixture["rp_id"].as_str().unwrap()
        );
    }
}

#[test]
fn mode1_rejects_a_signature_over_other_claims() {
    let credential = issue(DEFAULT_WORK_SCHEMA);
    let mut other = credential.clone();
    other.claims[3] = FieldElement::from(1_u64);
    let other = other
        .sign(&EdDSAPrivateKey::from_bytes(ISSUER_SEED))
        .unwrap();
    let mut forged = credential.clone();
    forged.signature = other.signature;
    assert_rejected(&mode1_inputs(&forged, DEFAULT_WORK_SCHEMA));
}

#[test]
fn mode1_rejects_another_schema() {
    let school = issue(DEFAULT_SCHOOL_SCHEMA);
    assert_rejected(&mode1_inputs(&school, DEFAULT_WORK_SCHEMA));
}

#[test]
fn mode1_rejects_a_nonzero_associated_data_hash() {
    let mut credential = issue(DEFAULT_WORK_SCHEMA);
    credential.associated_data_commitment = FieldElement::from(1_u64);
    assert_rejected(&mode1_inputs(&credential, DEFAULT_WORK_SCHEMA));
}
