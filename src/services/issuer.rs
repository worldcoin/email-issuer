use crate::{
    config::load_or_create_key,
    error::{Error, Result},
};
use email_poc_runtime::{
    CredentialParams, EdDSAPrivateKey, FieldElement, PublicKeyCoords, issue_credential,
};
use std::path::Path;
use zeroize::Zeroizing;

pub struct Issuer {
    seed: Zeroizing<[u8; 32]>,
    public: PublicKeyCoords,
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

    /// Signs a standard Credential V1 with `claims = [commitment, verified_at, POLICY_ID, 0...]`.
    pub fn issue(&self, commitment: FieldElement, params: CredentialParams) -> Result<String> {
        let signer = EdDSAPrivateKey::from_bytes(*self.seed);
        issue_credential(&signer, commitment, params).map_err(|_| {
            Error::unavailable("signing_failed", "The credential could not be signed.")
        })
    }
}
