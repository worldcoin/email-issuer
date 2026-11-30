use super::{
    google::GoogleEvidence,
    provekit::ProveKit,
    sessions::{random_field, random_token},
};
use crate::{
    Config,
    error::{Error, Result},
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
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, time::timeout};
use zeroize::{Zeroize, Zeroizing};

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

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuanceRecord {
    pub version: u8,
    pub proof: Value,
    pub client_id: String,
    pub modulus: String,
    pub verified_at: u64,
    pub commitment: String,
    pub issuer: PublicKeyCoords,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuanceBundle {
    pub id: String,
    pub record: IssuanceRecord,
    pub opening: String,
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
    commitment: String,
    issuer: PublicKeyCoords,
    header: BoundedBytes,
    payload: BoundedBytes,
    rsa_signature: Vec<u8>,
    redc: Vec<String>,
    enrollment: [u8; 32],
    opening: String,
    signed: IssuanceWitnessFields,
    email_salt: [u8; 32],
    domain_salt: [u8; 32],
}

impl Drop for IssuanceProverInput {
    fn drop(&mut self) {
        self.rsa_signature.zeroize();
        self.enrollment.zeroize();
        self.opening.zeroize();
        self.email_salt.zeroize();
        self.domain_salt.zeroize();
    }
}

pub struct Issuance {
    provekit: ProveKit,
    prover: PathBuf,
    verifier: PathBuf,
    directory: PathBuf,
    proving: Semaphore,
}

impl Issuance {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let directory = config.private_dir.join("issuances");
        fs::create_dir_all(&directory)?;
        Ok(Self {
            provekit: ProveKit::new(config.provekit_cli.clone()),
            prover: config.issuance_prover.clone(),
            verifier: config.issuance_verifier.clone(),
            directory,
            proving: Semaphore::new(1),
        })
    }

    pub async fn prove(
        &self,
        issued: &IssuedCredential,
        evidence: &GoogleEvidence,
        enrollment: Zeroizing<[u8; 32]>,
        client_id: &str,
    ) -> Result<IssuanceBundle> {
        let _permit = timeout(PROVE_QUEUE_TIMEOUT, self.proving.acquire())
            .await
            .map_err(|_| {
                tracing::warn!("Issuance prover queue timed out");
                Error::unavailable("The issuance prover is busy. Try again shortly.")
            })?
            .map_err(|_| Error::unavailable("The issuance prover is unavailable."))?;

        let opening = random_field();
        let commitment = issuance_commitment(&issued.credential, &opening).map_err(|_| {
            tracing::error!("Credential commitment calculation failed");
            Error::unavailable("The credential commitment failed.")
        })?;
        let input = inputs(
            issued,
            evidence,
            *enrollment,
            client_id,
            &opening,
            &commitment,
        )
        .map_err(|_| {
            tracing::warn!("Google ID token did not fit the issuance circuit bounds");
            Error::bad_request("The Google token is outside the supported proof format.")
        })?;

        let workspace = tempfile::tempdir()
            .map_err(|_| Error::unavailable("The issuance prover is unavailable."))?;
        let witness_path = workspace.path().join("Prover.toml");
        let proof_path = workspace.path().join("proof.json");
        let mut witness_toml =
            toml::to_string(&input).map_err(|_| Error::unavailable("The proof input failed."))?;
        drop(input);
        let write_result = tokio::fs::write(&witness_path, &witness_toml).await;
        witness_toml.zeroize();
        write_result.map_err(|_| Error::unavailable("The proof input could not be written."))?;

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
                "The public issuance proof did not verify.",
            ));
        }

        let proof_bytes = tokio::fs::read(&proof_path)
            .await
            .map_err(|_| Error::unavailable("The issuance proof is missing."))?;
        let proof: Value = serde_json::from_slice(&proof_bytes)
            .map_err(|_| Error::unavailable("The issuance proof is invalid."))?;

        let record = IssuanceRecord {
            version: 1,
            proof,
            client_id: client_id.to_owned(),
            modulus: URL_SAFE_NO_PAD.encode(&evidence.modulus),
            verified_at: evidence.verified_at,
            commitment,
            issuer: issued.issuer.clone(),
        };
        let bytes = serde_json::to_vec(&record)
            .map_err(|_| Error::unavailable("The issuance record is invalid."))?;
        let id = hex::encode(Sha256::digest(&bytes));
        self.write_record_atomically(&id, &bytes).await?;

        tracing::info!(
            elapsed_ms = started.elapsed().as_millis(),
            record_id = %id,
            "Issued credential with verified public issuance proof"
        );

        Ok(IssuanceBundle {
            id,
            record,
            opening,
        })
    }

    pub async fn record(&self, id: &str) -> Result<IssuanceRecord> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::bad_request("Invalid issuance record."));
        }
        let path = self.directory.join(format!("{id}.json"));
        let bytes = tokio::fs::read(path).await.map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Error::not_found("The issuance record was not found.")
            } else {
                Error::unavailable("The issuance record could not be read.")
            }
        })?;
        serde_json::from_slice(&bytes)
            .map_err(|_| Error::unavailable("The issuance record is invalid."))
    }

    async fn write_record_atomically(&self, id: &str, bytes: &[u8]) -> Result<()> {
        let staging = self.directory.join(format!(".{id}.{}.tmp", random_token()));
        let destination = self.directory.join(format!("{id}.json"));
        tokio::fs::write(&staging, bytes)
            .await
            .map_err(|_| Error::unavailable("The issuance record could not be saved."))?;
        if let Err(_err) = tokio::fs::rename(&staging, &destination).await {
            let _ = tokio::fs::remove_file(&staging).await;
            return Err(Error::unavailable(
                "The issuance record could not be saved.",
            ));
        }
        Ok(())
    }
}

pub fn inputs(
    issued: &IssuedCredential,
    evidence: &GoogleEvidence,
    enrollment: [u8; 32],
    client_id: &str,
    opening: &str,
    commitment: &str,
) -> anyhow::Result<IssuanceProverInput> {
    anyhow::ensure!(
        !client_id.is_empty() && client_id.len() <= MAX_AUD_BYTES,
        "Unsupported client ID length"
    );
    let parts: Vec<_> = evidence.token.split('.').collect();
    anyhow::ensure!(parts.len() == 3, "Invalid token");
    let mut header = URL_SAFE_NO_PAD.decode(parts[0])?;
    let mut payload = URL_SAFE_NO_PAD.decode(parts[1])?;
    let signature = URL_SAFE_NO_PAD.decode(parts[2])?;
    if header.len() > MAX_HEADER_BYTES
        || payload.len() > MAX_PAYLOAD_BYTES
        || signature.len() != RSA_SIGNATURE_BYTES
    {
        header.zeroize();
        payload.zeroize();
        anyhow::bail!("Unsupported token size");
    }
    if URL_SAFE_NO_PAD.encode(&header) != parts[0] || URL_SAFE_NO_PAD.encode(&payload) != parts[1] {
        header.zeroize();
        payload.zeroize();
        anyhow::bail!("Noncanonical token");
    }

    let redc = compute_barrett_redc(&evidence.modulus)?;
    let signed = issuance_fields(&issued.credential).map_err(anyhow::Error::msg)?;

    Ok(IssuanceProverInput {
        modulus: evidence.modulus.clone(),
        client_id_hash: Sha256::digest(client_id.as_bytes()).to_vec(),
        verified_at: evidence.verified_at.to_string(),
        commitment: commitment.to_owned(),
        issuer: issued.issuer.clone(),
        header: bounded_bytes(header, MAX_HEADER_BYTES),
        payload: bounded_bytes(payload, MAX_PAYLOAD_BYTES),
        rsa_signature: signature,
        redc,
        enrollment,
        opening: opening.to_owned(),
        signed,
        email_salt: issued.email_salt,
        domain_salt: issued.domain_salt,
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

fn bounded_bytes(mut bytes: Vec<u8>, max_len: usize) -> BoundedBytes {
    let len = bytes.len();
    bytes.resize(max_len, 0);
    BoundedBytes {
        storage: bytes,
        len,
    }
}
