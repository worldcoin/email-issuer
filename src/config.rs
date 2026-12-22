use crate::{
    requests::{Category, Environment},
    services::{allowlist::Allowlist, random_bytes},
};
use anyhow::{Context, ensure};
use email_poc_runtime::{DEFAULT_SCHOOL_SCHEMA, DEFAULT_WORK_SCHEMA};
use std::{
    collections::BTreeSet,
    env,
    fs::{self, OpenOptions},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use url::{Host, Url};
use zeroize::Zeroizing;

/// Google OAuth client IDs must fit the circuit's 119-byte `aud` bound.
const MAX_CLIENT_ID_BYTES: usize = 119;

pub struct Config {
    pub environment: Environment,
    pub listen: SocketAddr,
    pub public_url: Url,
    pub cors_origins: Vec<Url>,
    pub gateway_url: Url,
    pub work_schema_id: u64,
    pub school_schema_id: u64,
    /// The Google OAuth client ID that tokens must name as `aud`. No client secret: the
    /// issuer never talks to Google's token endpoint.
    pub google_client_id: Option<String>,
    /// Trusted Google signing keys. Tokens never choose this URL.
    pub google_jwks_url: Url,
    pub issuer_secret_signing_key: Option<Zeroizing<[u8; 32]>>,
    pub uniqueness_key: Option<Zeroizing<[u8; 32]>>,
    pub dynamodb_table: Option<String>,
    pub allowlist: Allowlist,
    pub private_dir: PathBuf,
    pub provekit_cli: PathBuf,
    pub ownership_key: PathBuf,
    pub evidence_verifier: PathBuf,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let env_or =
            |name: &str, default: &str| non_empty_env(name).unwrap_or_else(|| default.to_owned());
        let config = Self {
            environment: env_or("ENVIRONMENT", "staging").parse()?,
            listen: env_or("LISTEN_ADDR", "127.0.0.1:4180")
                .parse()
                .context("Invalid LISTEN_ADDR")?,
            public_url: env_or("PUBLIC_URL", "http://localhost:4180")
                .parse()
                .context("Invalid PUBLIC_URL")?,
            cors_origins: non_empty_env("CORS_ORIGINS")
                .map(|raw| parse_url_list(&raw, "CORS_ORIGINS"))
                .transpose()?
                .unwrap_or_default(),
            gateway_url: env_or(
                "WORLD_ID_GATEWAY_URL",
                "https://gateway.id-infra.worldcoin.dev/is-valid-root",
            )
            .parse()
            .context("Invalid WORLD_ID_GATEWAY_URL")?,
            work_schema_id: env_schema("ISSUER_SCHEMA_ID_WORK", DEFAULT_WORK_SCHEMA)?,
            school_schema_id: env_schema("ISSUER_SCHEMA_ID_SCHOOL", DEFAULT_SCHOOL_SCHEMA)?,
            google_client_id: non_empty_env("GOOGLE_CLIENT_ID"),
            google_jwks_url: env_or(
                "GOOGLE_JWKS_URL",
                "https://www.googleapis.com/oauth2/v3/certs",
            )
            .parse()
            .context("Invalid GOOGLE_JWKS_URL")?,
            issuer_secret_signing_key: env_key("ISSUER_SECRET_SIGNING_KEY")?,
            uniqueness_key: env_key("UNIQUENESS_KEY")?,
            dynamodb_table: non_empty_env("DYNAMODB_TABLE"),
            allowlist: Allowlist::from_env()?,
            private_dir: env_or("PRIVATE_DIR", ".private").into(),
            provekit_cli: env_or("PROVEKIT_CLI", "proof/.tools/bin/provekit-cli").into(),
            ownership_key: env_or("OWNERSHIP_KEY", "artifacts/ownership.pkv").into(),
            evidence_verifier: env_or("EVIDENCE_VERIFIER", "artifacts/evidence.pkv").into(),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure_web_url(&self.public_url, true, "PUBLIC_URL")?;
        ensure_web_url(&self.gateway_url, false, "WORLD_ID_GATEWAY_URL")?;
        ensure_web_url(&self.google_jwks_url, false, "GOOGLE_JWKS_URL")?;
        ensure!(
            self.google_client_id
                .as_deref()
                .is_none_or(|id| !id.is_empty() && id.len() <= MAX_CLIENT_ID_BYTES),
            "GOOGLE_CLIENT_ID must be 1 to {MAX_CLIENT_ID_BYTES} bytes"
        );
        for origin in &self.cors_origins {
            ensure_web_url(origin, true, "CORS_ORIGINS")?;
        }
        ensure!(
            self.work_schema_id != 0 && self.school_schema_id != 0,
            "ISSUER_SCHEMA_ID_WORK and ISSUER_SCHEMA_ID_SCHOOL must be non-zero"
        );
        ensure!(
            self.work_schema_id != self.school_schema_id,
            "ISSUER_SCHEMA_ID_WORK and ISSUER_SCHEMA_ID_SCHOOL must be distinct"
        );
        ensure!(
            self.dynamodb_table.is_some() || (!self.is_https() && self.listen.ip().is_loopback()),
            "DYNAMODB_TABLE is required outside the local loopback demo"
        );
        if self.environment.is_production() {
            ensure!(
                self.is_https(),
                "PUBLIC_URL must use HTTPS when ENVIRONMENT=production"
            );
        }
        if self.requires_provisioned_secrets() {
            ensure!(
                self.google_client_id.is_some(),
                "GOOGLE_CLIENT_ID is required for persistent deployments"
            );
            ensure!(
                self.issuer_secret_signing_key.is_some(),
                "ISSUER_SECRET_SIGNING_KEY is required for persistent deployments"
            );
            ensure!(
                self.uniqueness_key.is_some(),
                "UNIQUENESS_KEY is required for persistent deployments"
            );
        }
        // Uniqueness is a prototype issuer HMAC over a guessable email digest. It must not
        // protect real accounts, so production cannot start until the OPRF replaces it.
        ensure!(
            !self.environment.is_production(),
            "ENVIRONMENT=production is disabled: email uniqueness is a prototype issuer HMAC"
        );

        for (path, message) in [
            (&self.provekit_cli, "Build the proof tools first"),
            (&self.ownership_key, "The ownership verifier key is missing"),
            (
                &self.evidence_verifier,
                "Build the email evidence verifier first",
            ),
        ] {
            ensure!(path.is_file(), "{message}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&self.provekit_cli)
                .context("Cannot inspect PROVEKIT_CLI")?
                .permissions()
                .mode();
            ensure!(mode & 0o111 != 0, "PROVEKIT_CLI must be executable");
        }
        Ok(())
    }

    pub fn is_https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    pub fn requires_provisioned_secrets(&self) -> bool {
        self.dynamodb_table.is_some() || self.is_https() || self.environment.is_production()
    }

    pub fn public_origin(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn allowed_cors_origins(&self) -> Vec<String> {
        self.cors_origins
            .iter()
            .map(|url| url.origin().ascii_serialization())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub const fn schema_id_for(&self, category: Category) -> u64 {
        match category {
            Category::Work => self.work_schema_id,
            Category::School => self.school_schema_id,
        }
    }

    pub fn category_for(&self, issuer_schema_id: u64) -> Option<Category> {
        [Category::Work, Category::School]
            .into_iter()
            .find(|&category| self.schema_id_for(category) == issuer_schema_id)
    }
}

pub fn parse_u64_dec_or_hex(raw: &str) -> anyhow::Result<u64> {
    let trimmed = raw.trim();
    match strip_hex_prefix(trimmed) {
        Some(hex_part) => Ok(u64::from_str_radix(hex_part, 16)?),
        None => Ok(trimmed.parse::<u64>()?),
    }
}

pub fn parse_hex_key_32(raw: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let trimmed = raw.trim();
    let hex_part = strip_hex_prefix(trimmed).unwrap_or(trimmed);
    let bytes = Zeroizing::new(
        hex::decode(hex_part).map_err(|_| anyhow::anyhow!("Expected 32-byte (64 hex char) key"))?,
    );
    let array: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("Expected 32-byte (64 hex char) key"))?;
    Ok(Zeroizing::new(array))
}

pub(crate) fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Returns `configured` if supplied via env, or loads/creates a persistent `0600` 32-byte key in
/// `directory/filename` for loopback staging demos.
pub(crate) fn load_or_create_key(
    configured: Option<Zeroizing<[u8; 32]>>,
    directory: &Path,
    filename: &str,
    env_name: &str,
    require_configured: bool,
) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    if let Some(key) = configured {
        return Ok(key);
    }
    ensure!(
        !require_configured,
        "{env_name} is required when PUBLIC_URL uses HTTPS or ENVIRONMENT=production"
    );

    let path = directory.join(filename);
    if !path.exists() {
        fs::create_dir_all(directory)?;
        if directory != Path::new(".") {
            set_mode(directory, 0o700)?;
        }
        tracing::warn!(
            path = %path.display(),
            env = env_name,
            "Generating a local demo key. Set the environment variable for persistent deployments."
        );
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let generated = Zeroizing::new(random_bytes());
        let encoded = Zeroizing::new(serde_json::to_vec(&*generated)?);
        match options.open(&path) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&path);
                    return Err(err.into());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path)?.permissions().mode();
        if mode & 0o077 != 0 {
            tracing::warn!(
                path = %path.display(),
                mode = format!("{:o}", mode & 0o777),
                "Key file is readable by other users; restrict it to 0400 or 0600"
            );
        }
    }

    let raw = Zeroizing::new(fs::read(&path)?);
    let parsed: [u8; 32] = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("{filename} must be a JSON array of 32 bytes"))?;
    Ok(Zeroizing::new(parsed))
}

fn env_schema(name: &str, default: u64) -> anyhow::Result<u64> {
    match non_empty_env(name) {
        Some(raw) => parse_u64_dec_or_hex(&raw).with_context(|| format!("Invalid {name}")),
        None => Ok(default),
    }
}

fn env_key(name: &str) -> anyhow::Result<Option<Zeroizing<[u8; 32]>>> {
    non_empty_env(name)
        .map(|raw| parse_hex_key_32(&raw).with_context(|| format!("Invalid {name}")))
        .transpose()
}

fn strip_hex_prefix(value: &str) -> Option<&str> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn parse_url_list(raw: &str, env_name: &str) -> anyhow::Result<Vec<Url>> {
    raw.split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            entry
                .parse::<Url>()
                .with_context(|| format!("Invalid {env_name} entry"))
        })
        .collect()
}

fn ensure_web_url(url: &Url, require_origin: bool, label: &str) -> anyhow::Result<()> {
    ensure!(
        is_https_or_loopback_http(url),
        "{label} must use HTTPS or loopback HTTP"
    );
    ensure_clean_url(url)?;
    ensure!(
        !require_origin || url.path() == "/",
        "{label} must be an origin"
    );
    Ok(())
}

fn ensure_clean_url(url: &Url) -> anyhow::Result<()> {
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.query().is_none(),
        "Use a URL without credentials, a query, or a fragment"
    );
    Ok(())
}

fn is_https_or_loopback_http(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(Host::Domain("localhost")) => true,
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        },
        _ => false,
    }
}
