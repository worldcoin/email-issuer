use crate::{
    requests::{Category, Environment},
    services::{allowlist::Allowlist, google::GoogleClient, sessions::random_bytes},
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

const FORBIDDEN_RETURN_SCHEMES: &[&str] = &[
    "javascript",
    "data",
    "file",
    "blob",
    "vbscript",
    "about",
    "ws",
    "wss",
    "ftp",
    "ftps",
];

pub struct Config {
    pub environment: Environment,
    pub listen: SocketAddr,
    pub public_url: Url,
    pub return_urls: Vec<Url>,
    pub cors_origins: Vec<Url>,
    pub gateway_url: Url,
    pub work_schema_id: u64,
    pub school_schema_id: u64,
    pub google_client: Option<GoogleClient>,
    pub issuer_secret_signing_key: Option<Zeroizing<[u8; 32]>>,
    pub uniqueness_key: Option<Zeroizing<[u8; 32]>>,
    pub reservations_table: Option<String>,
    pub issuance_s3_bucket: Option<String>,
    pub issuance_s3_prefix: String,
    pub issuance_s3_path_style: bool,
    pub allowlist: Allowlist,
    pub private_dir: PathBuf,
    pub provekit_cli: PathBuf,
    pub ownership_key: PathBuf,
    pub issuance_prover: PathBuf,
    pub issuance_verifier: PathBuf,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let env_or =
            |name: &str, default: &str| non_empty_env(name).unwrap_or_else(|| default.to_owned());
        let google_client = match (
            non_empty_env("GOOGLE_CLIENT_ID"),
            non_empty_env("GOOGLE_CLIENT_SECRET"),
        ) {
            (Some(client_id), Some(client_secret)) => Some(GoogleClient {
                client_id,
                client_secret,
            }),
            (None, None) => None,
            _ => anyhow::bail!("Set both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET, or neither"),
        };

        let config = Self {
            environment: env_or("ENVIRONMENT", "staging").parse()?,
            listen: env_or("LISTEN_ADDR", "127.0.0.1:4180")
                .parse()
                .context("Invalid LISTEN_ADDR")?,
            public_url: env_or("PUBLIC_URL", "http://localhost:4180")
                .parse()
                .context("Invalid PUBLIC_URL")?,
            return_urls: parse_url_list(
                &env_or("RETURN_URLS", "http://localhost:4173/email-poc"),
                "RETURN_URLS",
            )?,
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
            google_client,
            issuer_secret_signing_key: env_key("ISSUER_SECRET_SIGNING_KEY")?,
            uniqueness_key: env_key("UNIQUENESS_KEY")?,
            reservations_table: non_empty_env("RESERVATIONS_TABLE"),
            issuance_s3_bucket: non_empty_env("ISSUANCE_S3_BUCKET"),
            issuance_s3_prefix: normalize_s3_prefix(non_empty_env("ISSUANCE_S3_PREFIX")),
            issuance_s3_path_style: non_empty_env("AWS_ENDPOINT_URL").is_some(),
            allowlist: Allowlist::from_env()?,
            private_dir: env_or("PRIVATE_DIR", ".private").into(),
            provekit_cli: env_or("PROVEKIT_CLI", "proof/.tools/bin/provekit-cli").into(),
            ownership_key: env_or("OWNERSHIP_KEY", "artifacts/ownership.pkv").into(),
            issuance_prover: env_or("ISSUANCE_PROVER", "artifacts/issuance.pkp").into(),
            issuance_verifier: env_or("ISSUANCE_VERIFIER", "artifacts/issuance.pkv").into(),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure_web_url(&self.public_url, true, "PUBLIC_URL")?;
        ensure_web_url(&self.gateway_url, false, "WORLD_ID_GATEWAY_URL")?;
        ensure!(
            !self.return_urls.is_empty(),
            "Configure at least one RETURN_URLS entry"
        );
        for url in &self.return_urls {
            validate_return_url(url)?;
        }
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
        if self.requires_provisioned_secrets() {
            ensure!(
                self.is_https(),
                "PUBLIC_URL must use HTTPS when ENVIRONMENT=production"
            );
            ensure!(
                self.google_client.is_some(),
                "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are required when PUBLIC_URL uses HTTPS or ENVIRONMENT=production"
            );
            ensure!(
                self.issuer_secret_signing_key.is_some(),
                "ISSUER_SECRET_SIGNING_KEY is required when PUBLIC_URL uses HTTPS or ENVIRONMENT=production"
            );
            ensure!(
                self.uniqueness_key.is_some(),
                "UNIQUENESS_KEY is required when PUBLIC_URL uses HTTPS or ENVIRONMENT=production"
            );
        }
        if let Some(table) = &self.reservations_table {
            ensure!(
                (3..=255).contains(&table.len())
                    && table
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
                "Invalid RESERVATIONS_TABLE name"
            );
            ensure!(
                self.uniqueness_key.is_some(),
                "UNIQUENESS_KEY is required with RESERVATIONS_TABLE"
            );
        } else {
            ensure!(
                !self.requires_provisioned_secrets(),
                "RESERVATIONS_TABLE is required for HTTPS and production"
            );
        }
        if self.environment.is_production() {
            ensure!(
                self.issuance_s3_bucket.is_some(),
                "ISSUANCE_S3_BUCKET is required when ENVIRONMENT=production"
            );
            ensure!(
                !self.allowlist.is_empty(),
                "Configure a non-empty allowlist when ENVIRONMENT=production"
            );
        }

        for (path, message) in [
            (&self.provekit_cli, "Build the proof tools first"),
            (&self.ownership_key, "The ownership verifier key is missing"),
            (&self.issuance_prover, "Build the issuance prover first"),
            (&self.issuance_verifier, "Build the issuance verifier first"),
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
        self.is_https() || self.environment.is_production()
    }

    pub fn public_origin(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn allowed_cors_origins(&self) -> Vec<String> {
        self.return_urls
            .iter()
            .filter(|url| matches!(url.scheme(), "http" | "https"))
            .chain(&self.cors_origins)
            .map(|url| url.origin().ascii_serialization())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn match_return_url(&self, raw: &str) -> Option<Url> {
        self.return_urls
            .iter()
            .find(|allowed| allowed.as_str() == raw)
            .cloned()
    }

    pub fn default_return_url(&self) -> &Url {
        &self.return_urls[0]
    }

    pub const fn schema_id_for(&self, category: Category) -> u64 {
        match category {
            Category::Work => self.work_schema_id,
            Category::School => self.school_schema_id,
        }
    }

    pub fn callback_url(&self) -> Url {
        self.public_path("v1/google/callback")
    }

    pub fn authorize_url(&self, enrollment_id: &str) -> Url {
        self.public_path(&format!("v1/enrollments/{enrollment_id}/authorize"))
    }

    pub fn start_url(&self, enrollment_id: &str, token: &str) -> Url {
        let mut url = self.public_path(&format!("v1/enrollments/{enrollment_id}/start"));
        url.query_pairs_mut().append_pair("token", token);
        url
    }

    fn public_path(&self, path: &str) -> Url {
        self.public_url
            .join(path)
            .expect("relative issuer path is valid")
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

fn normalize_s3_prefix(raw: Option<String>) -> String {
    match raw.as_deref().map(|value| value.trim_matches('/')) {
        Some(trimmed) if !trimmed.is_empty() => format!("{trimmed}/"),
        _ => String::new(),
    }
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

fn validate_return_url(url: &Url) -> anyhow::Result<()> {
    ensure_clean_url(url)?;
    if is_https_or_loopback_http(url) {
        return Ok(());
    }
    let scheme = url.scheme();
    ensure!(
        scheme != "http",
        "HTTP return URLs are only allowed on loopback addresses"
    );
    ensure!(
        !FORBIDDEN_RETURN_SCHEMES.contains(&scheme),
        "Unsupported return URL scheme: {scheme}"
    );
    ensure!(
        url.has_host() || (!url.path().is_empty() && url.path() != "/"),
        "Custom return URL must include a host or path (e.g. worldid://email-callback)"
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
