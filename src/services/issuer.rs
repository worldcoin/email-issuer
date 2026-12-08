use super::{issuance::IssuanceBundle, sessions::random_bytes};
use crate::{
    error::{Error, Result},
    requests::Subject,
};
use email_poc_runtime::{EdDSAPrivateKey, IssuedCredential, PublicKeyCoords, issue_credential};
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

pub struct Issuer {
    seed: Zeroizing<[u8; 32]>,
    public: PublicKeyCoords,
}

#[derive(Clone, Serialize)]
pub struct IssuedCredentialResponse {
    #[serde(flatten)]
    pub credential: IssuedCredential,
    pub environment: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuance: Option<IssuanceBundle>,
}

impl Issuer {
    /// Loads the issuer signing seed from `path`. When the file is missing, `generate` decides
    /// whether to create a new local key (loopback demos) or refuse to start (deployments).
    pub fn load(path: &Path, generate: bool) -> anyhow::Result<Self> {
        if !path.exists() {
            anyhow::ensure!(
                generate,
                "The issuer key {} is missing. Deployed issuers must load a provisioned key; \
                 mount it from the secret store and set ISSUER_KEY_FILE.",
                path.display()
            );
            let directory = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            fs::create_dir_all(directory)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
            }
            tracing::warn!(
                path = %path.display(),
                "Generating a local demo issuer key. Credentials it signs are only valid for this key."
            );
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let generated = Zeroizing::new(random_bytes());
            let mut encoded = serde_json::to_vec(&*generated)?;
            let write_result = match options.open(path) {
                Ok(mut file) => {
                    let result = file.write_all(&encoded).and_then(|()| file.sync_all());
                    if result.is_err() {
                        let _ = fs::remove_file(path);
                    }
                    result
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
                Err(error) => Err(error),
            };
            encoded.zeroize();
            write_result?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{:o}", mode & 0o777),
                    "The issuer key is readable by other users; restrict it to 0400 or 0600"
                );
            }
        }

        let mut raw = fs::read(path)?;
        // The parse error can quote the file's contents, so it is replaced before it reaches a log.
        let parsed: anyhow::Result<[u8; 32]> = serde_json::from_slice(&raw)
            .map_err(|_| anyhow::anyhow!("The issuer key must be a JSON array of 32 bytes"));
        raw.zeroize();
        let seed = Zeroizing::new(parsed?);
        let public = PublicKeyCoords::from(&EdDSAPrivateKey::from_bytes(*seed).public());

        Ok(Self { seed, public })
    }

    pub fn public_key(&self) -> &PublicKeyCoords {
        &self.public
    }

    pub fn issue(
        &self,
        email: &str,
        subject: &Subject,
        verified_at: u64,
    ) -> Result<IssuedCredentialResponse> {
        let signer = EdDSAPrivateKey::from_bytes(*self.seed);
        let credential = issue_credential(
            &signer,
            email,
            subject.as_field(),
            verified_at,
            random_bytes(),
            random_bytes(),
        )
        .map_err(|_| Error::unavailable("The credential could not be signed."))?;

        Ok(IssuedCredentialResponse {
            credential,
            environment: "staging",
            issuance: None,
        })
    }
}
