use super::provekit::ProveKit;
use crate::{
    error::{Error, Result},
    requests::{BindingChallenge, OwnershipSubmission, Subject},
};
use email_poc_runtime::{FieldElement, convert_ownership_proof};
use reqwest::Client;
use serde::Deserialize;
use std::{path::PathBuf, time::Duration};
use url::Url;

const MAX_ENCODED_PROOF_LEN: usize = 1_500_000;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);
const INVALID_PROOF: Error = Error::bad_request(
    "invalid_ownership_proof",
    "Invalid account ownership proof.",
);
const INVALID_CHALLENGE: Error =
    Error::unavailable("invalid_challenge", "The challenge field is invalid.");
const VERIFIER_UNAVAILABLE: Error =
    Error::unavailable("verifier_unavailable", "The verifier is not available.");

pub struct Ownership {
    pub provekit: ProveKit,
    pub verifier: PathBuf,
    pub gateway: Url,
    pub http: Client,
}

impl Ownership {
    pub async fn verify(
        &self,
        submission: &OwnershipSubmission,
        subject: Subject,
        challenge: &BindingChallenge,
    ) -> Result<()> {
        if submission.proof.len() > MAX_ENCODED_PROOF_LEN {
            return Err(INVALID_PROOF);
        }
        let nonce: FieldElement = challenge.nonce.parse().map_err(|_| INVALID_CHALLENGE)?;
        let context: FieldElement = challenge.context.parse().map_err(|_| INVALID_CHALLENGE)?;
        let converted =
            convert_ownership_proof(&submission.proof, subject.as_field(), nonce, context)
                .map_err(|_| INVALID_PROOF)?;

        let directory = tempfile::tempdir().map_err(|_| VERIFIER_UNAVAILABLE)?;
        let proof_path = directory.path().join("proof.json");
        let proof_bytes = serde_json::to_vec(&converted.proof).map_err(|_| VERIFIER_UNAVAILABLE)?;
        tokio::fs::write(&proof_path, proof_bytes)
            .await
            .map_err(|_| VERIFIER_UNAVAILABLE)?;

        if let Err(err) = self
            .provekit
            .verify(&self.verifier, &proof_path, VERIFY_TIMEOUT)
            .await
        {
            tracing::warn!(reason = %err, "Ownership proof verification failed");
            return Err(Error::bad_request(
                "invalid_ownership_proof",
                "The cryptographic ownership proof is invalid.",
            ));
        }

        #[derive(Deserialize)]
        struct RootResult {
            valid: bool,
        }
        let root_hex = converted.root.to_string();
        let response = self
            .http
            .get(self.gateway.clone())
            .query(&[("root", root_hex.as_str())])
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|err| {
                tracing::warn!(reason = %err.without_url(), "World ID gateway root check failed");
                Error::unavailable(
                    "registry_unavailable",
                    "The World ID registry is not available. Try again later.",
                )
            })?
            .json::<RootResult>()
            .await
            .map_err(|_| {
                tracing::warn!("World ID gateway returned an invalid root-check body");
                Error::unavailable(
                    "registry_unavailable",
                    "The World ID registry response is invalid.",
                )
            })?;

        if !response.valid {
            tracing::warn!("Ownership proof referenced an invalid or expired World ID root");
            return Err(Error::bad_request(
                "invalid_merkle_root",
                "The account root is invalid or expired. Refresh your World ID and try again.",
            ));
        }
        Ok(())
    }
}
