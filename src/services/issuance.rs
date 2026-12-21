use super::{
    google::GoogleEvidence, provekit::ProveKit, sessions::random_field, storage::IssuanceStore,
};
use crate::{
    Config,
    error::{Error, Result},
    requests::{Category, Subjects},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use email_poc_runtime::{
    IssuanceWitnessFields, IssuedCredential, PublicKeyCoords, issuance_commitment, issuance_fields,
};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, time::timeout};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const ISSUANCE_RECORD_VERSION: u8 = 2;

const PROVE_QUEUE_TIMEOUT: Duration = Duration::from_secs(30);
const PROVE_TIMEOUT: Duration = Duration::from_secs(300);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 1024;
const MAX_AUD_BYTES: usize = 119;
const RSA_SIGNATURE_BYTES: usize = 256;
const BARRETT_LIMBS: usize = 18;
const BARRETT_LIMB_BYTES: usize = 15;
const BARRETT_SHIFT_BITS: usize = 4102;
const PROVER_UNAVAILABLE: Error =
    Error::unavailable("prover_unavailable", "The issuance prover is unavailable.");

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuanceRecord {
    pub version: u8,
    pub proof: Value,
    pub client_id: String,
    pub modulus: String,
    pub verified_at: u64,
    pub issuer_schema_id: u64,
    pub commitment: String,
    pub issuer: PublicKeyCoords,
}

/// Lightweight pointer returned to mobile/web clients without inlining the ~500 KB proof blob.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssuanceSummary {
    pub id: String,
    pub commitment: String,
    pub opening: String,
    pub url: Url,
}

#[derive(Serialize)]
struct BoundedBytes {
    storage: Vec<u8>,
    len: usize,
}

impl Drop for BoundedBytes {
    fn drop(&mut self) {
        self.storage.zeroize();
    }
}

#[derive(Serialize)]
pub struct IssuanceProverInput {
    modulus: Vec<u8>,
    client_id_hash: Vec<u8>,
    verified_at: String,
    issuer_schema_id: String,
    commitment: String,
    issuer: PublicKeyCoords,
    header: BoundedBytes,
    payload: BoundedBytes,
    rsa_signature: Vec<u8>,
    redc: Vec<String>,
    enrollment: [u8; 32],
    work_subject: String,
    school_subject: String,
    opening: String,
    email_salt: String,
    signed: IssuanceWitnessFields,
}

impl Drop for IssuanceProverInput {
    fn drop(&mut self) {
        self.rsa_signature.zeroize();
        self.enrollment.zeroize();
        self.work_subject.zeroize();
        self.school_subject.zeroize();
        self.opening.zeroize();
        self.email_salt.zeroize();
    }
}

pub struct Issuance {
    provekit: ProveKit,
    prover: PathBuf,
    verifier: PathBuf,
    store: IssuanceStore,
    public_url: Url,
    proving: Semaphore,
}

impl Issuance {
    pub async fn new(config: &Config) -> anyhow::Result<Self> {
        let store = IssuanceStore::from_config(config).await?;
        Ok(Self {
            provekit: ProveKit::new(config.provekit_cli.clone()),
            prover: config.issuance_prover.clone(),
            verifier: config.issuance_verifier.clone(),
            store,
            public_url: config.public_url.clone(),
            proving: Semaphore::new(1),
        })
    }

    pub async fn check_ready(&self) -> std::result::Result<(), &'static str> {
        if !self.prover.is_file() || !self.verifier.is_file() {
            return Err("Issuance proving keys are missing.");
        }
        self.store.check_ready().await
    }

    pub async fn prove(
        &self,
        issued: &IssuedCredential,
        evidence: &GoogleEvidence,
        enrollment: Zeroizing<[u8; 32]>,
        subjects: &Subjects,
        client_id: &str,
    ) -> Result<IssuanceSummary> {
        let _permit = timeout(PROVE_QUEUE_TIMEOUT, self.proving.acquire())
            .await
            .map_err(|_| {
                tracing::warn!("Issuance prover queue timed out");
                Error::unavailable(
                    "prover_busy",
                    "The issuance prover is busy. Try again shortly.",
                )
            })?
            .map_err(|_| PROVER_UNAVAILABLE)?;

        let opening = random_field();
        let commitment = issuance_commitment(&issued.credential, &opening).map_err(|_| {
            tracing::error!("Credential commitment calculation failed");
            Error::unavailable("commitment_failed", "The credential commitment failed.")
        })?;
        let input = inputs(
            issued,
            evidence,
            *enrollment,
            subjects,
            client_id,
            &opening,
            &commitment,
        )
        .map_err(|_| {
            tracing::warn!("Google ID token did not fit the issuance circuit bounds");
            Error::bad_request(
                "unsupported_token_format",
                "The Google token is outside the supported proof format.",
            )
        })?;

        let workspace = tempfile::tempdir().map_err(|_| PROVER_UNAVAILABLE)?;
        let witness_path = workspace.path().join("Prover.toml");
        let proof_path = workspace.path().join("proof.json");
        let witness_toml = Zeroizing::new(toml::to_string(&input).map_err(|_| PROVER_UNAVAILABLE)?);
        drop(input);
        tokio::fs::write(&witness_path, witness_toml.as_bytes())
            .await
            .map_err(|_| PROVER_UNAVAILABLE)?;
        drop(witness_toml);

        let started = Instant::now();
        let prove_result = self
            .provekit
            .prove(&self.prover, &witness_path, &proof_path, PROVE_TIMEOUT)
            .await;
        // Remove private witness bytes immediately after proving completes.
        let _ = tokio::fs::remove_file(&witness_path).await;
        if let Err(err) = prove_result {
            tracing::error!(reason = %err, "Public issuance proof generation failed");
            return Err(Error::unavailable(
                "issuance_proof_failed",
                "The public issuance proof could not be created.",
            ));
        }

        if let Err(err) = self
            .provekit
            .verify(&self.verifier, &proof_path, VERIFY_TIMEOUT)
            .await
        {
            tracing::error!(reason = %err, "Generated public issuance proof failed verification");
            return Err(Error::unavailable(
                "issuance_proof_invalid",
                "The public issuance proof did not verify.",
            ));
        }

        let proof_bytes = tokio::fs::read(&proof_path).await.map_err(|_| {
            Error::unavailable("issuance_proof_failed", "The issuance proof is missing.")
        })?;
        let proof: Value = serde_json::from_slice(&proof_bytes).map_err(|_| {
            Error::unavailable("issuance_proof_invalid", "The issuance proof is invalid.")
        })?;

        let record = IssuanceRecord {
            version: ISSUANCE_RECORD_VERSION,
            proof,
            client_id: client_id.to_owned(),
            modulus: URL_SAFE_NO_PAD.encode(&evidence.modulus),
            verified_at: evidence.verified_at,
            issuer_schema_id: issued.issuer_schema_id,
            commitment: commitment.clone(),
            issuer: issued.issuer.clone(),
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|_| Error::unavailable("storage_error", "The issuance record is invalid."))?;
        let id = hex::encode(Sha256::digest(&bytes));
        self.store.put(&id, &bytes).await?;

        let url = self
            .public_url
            .join(&format!("v1/issuances/{id}"))
            .expect("relative issuance path is valid");

        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            record_id = %id,
            issuer_schema_id = issued.issuer_schema_id,
            "Issued credential with verified public issuance proof"
        );

        Ok(IssuanceSummary {
            id,
            commitment,
            opening,
            url,
        })
    }

    pub async fn record(&self, id: &str) -> Result<IssuanceRecord> {
        let bytes = self.store.get(id).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| Error::unavailable("storage_error", "The issuance record is invalid."))
    }
}

pub fn inputs(
    issued: &IssuedCredential,
    evidence: &GoogleEvidence,
    enrollment: [u8; 32],
    subjects: &Subjects,
    client_id: &str,
    opening: &str,
    commitment: &str,
) -> anyhow::Result<IssuanceProverInput> {
    anyhow::ensure!(
        !client_id.is_empty() && client_id.len() <= MAX_AUD_BYTES,
        "Unsupported client ID length"
    );
    let mut parts = evidence.token.split('.');
    let (Some(raw_header), Some(raw_payload), Some(raw_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        anyhow::bail!("Invalid token");
    };
    let header = Zeroizing::new(URL_SAFE_NO_PAD.decode(raw_header)?);
    let payload = Zeroizing::new(URL_SAFE_NO_PAD.decode(raw_payload)?);
    let mut signature = Zeroizing::new(URL_SAFE_NO_PAD.decode(raw_sig)?);
    anyhow::ensure!(
        header.len() <= MAX_HEADER_BYTES
            && payload.len() <= MAX_PAYLOAD_BYTES
            && signature.len() == RSA_SIGNATURE_BYTES,
        "Unsupported token size"
    );
    anyhow::ensure!(
        URL_SAFE_NO_PAD.encode(&*header) == raw_header
            && URL_SAFE_NO_PAD.encode(&*payload) == raw_payload,
        "Noncanonical token"
    );

    let redc = compute_barrett_redc(&evidence.modulus)?;
    let signed = issuance_fields(&issued.credential).map_err(anyhow::Error::msg)?;

    Ok(IssuanceProverInput {
        modulus: evidence.modulus.clone(),
        client_id_hash: Sha256::digest(client_id.as_bytes()).to_vec(),
        verified_at: evidence.verified_at.to_string(),
        issuer_schema_id: issued.issuer_schema_id.to_string(),
        commitment: commitment.to_owned(),
        issuer: issued.issuer.clone(),
        header: bounded_bytes(header, MAX_HEADER_BYTES),
        payload: bounded_bytes(payload, MAX_PAYLOAD_BYTES),
        rsa_signature: std::mem::take(&mut *signature),
        redc,
        enrollment,
        work_subject: subjects.field_for(Category::Work).to_string(),
        school_subject: subjects.field_for(Category::School).to_string(),
        opening: opening.to_owned(),
        email_salt: issued.email_salt.clone(),
        signed,
    })
}

/// Computes Noir bignum's 18-limb Barrett reduction parameter (`2^4102 / modulus`, 6 overflow bits).
pub fn compute_barrett_redc(modulus_bytes: &[u8]) -> anyhow::Result<Vec<String>> {
    let modulus = BigUint::from_bytes_be(modulus_bytes);
    anyhow::ensure!(modulus.bits() == 2048, "Unsupported Google key");

    let redc = (BigUint::from(1_u8) << BARRETT_SHIFT_BITS) / modulus;
    let mut redc_bytes = redc.to_bytes_le();
    redc_bytes.resize(BARRETT_LIMBS * BARRETT_LIMB_BYTES, 0);
    Ok(redc_bytes
        .chunks(BARRETT_LIMB_BYTES)
        .map(|limb| BigUint::from_bytes_le(limb).to_string())
        .collect())
}

fn bounded_bytes(mut bytes: Zeroizing<Vec<u8>>, max_len: usize) -> BoundedBytes {
    let mut storage = std::mem::take(&mut *bytes);
    let len = storage.len();
    storage.resize(max_len, 0);
    BoundedBytes { storage, len }
}
