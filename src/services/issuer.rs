use super::issuance::IssuanceSummary;
use crate::{
    config::load_or_create_key,
    error::{Error, Result},
    requests::{Category, Environment, Operation, Provider},
};
use email_poc_runtime::{
    CredentialParams, EdDSAPrivateKey, IssuedCredential, PublicKeyCoords, issue_credential,
};
use serde::Serialize;
use std::path::Path;
use zeroize::Zeroizing;

pub struct Issuer {
    seed: Zeroizing<[u8; 32]>,
    public: PublicKeyCoords,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompletedCredential {
    pub category: Category,
    pub category_mask: u8,
    pub issuer_schema_id: u64,
    pub environment: Environment,
    pub provider: Provider,
    pub operation: Operation,
    pub binding: &'static str,
    pub email: String,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Standard Base64-encoded UTF-8 JSON bytes of `world_id_primitives::Credential`.
    pub credential: String,
    pub issuer: PublicKeyCoords,
    pub issuance: IssuanceSummary,
}

impl Issuer {
    pub fn from_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        let public = PublicKeyCoords::from(&EdDSAPrivateKey::from_bytes(*seed).public());
        Self { seed, public }
    }

    pub fn load_or_create(
        configured: Option<Zeroizing<[u8; 32]>>,
        directory: &Path,
        require_configured: bool,
    ) -> anyhow::Result<Self> {
        let seed = load_or_create_key(
            configured,
            directory,
            "issuer-key.json",
            "ISSUER_SECRET_SIGNING_KEY",
            require_configured,
        )?;
        Ok(Self::from_seed(seed))
    }

    pub fn public_key(&self) -> &PublicKeyCoords {
        &self.public
    }

    pub fn issue(&self, email: &str, params: CredentialParams) -> Result<IssuedCredential> {
        let signer = EdDSAPrivateKey::from_bytes(*self.seed);
        issue_credential(&signer, email, params).map_err(|_| {
            Error::unavailable("signing_failed", "The credential could not be signed.")
        })
    }
}
