use anyhow::{Context, ensure};
use std::{env, net::SocketAddr, path::PathBuf};
use url::{Host, Url};

pub struct Config {
    pub listen: SocketAddr,
    pub public_url: Url,
    pub wallet_url: Url,
    pub gateway_url: Url,
    pub private_dir: PathBuf,
    pub issuer_key: PathBuf,
    pub google_client: PathBuf,
    pub provekit_cli: PathBuf,
    pub ownership_key: PathBuf,
    pub issuance_prover: PathBuf,
    pub issuance_verifier: PathBuf,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let env_or = |name: &str, default: &str| env::var(name).unwrap_or_else(|_| default.into());
        let private_dir: PathBuf = env_or("PRIVATE_DIR", ".private").into();
        let config = Self {
            listen: env_or("LISTEN_ADDR", "127.0.0.1:4180")
                .parse()
                .context("Invalid LISTEN_ADDR")?,
            public_url: env_or("PUBLIC_URL", "http://localhost:4180")
                .parse()
                .context("Invalid PUBLIC_URL")?,
            wallet_url: env_or("WALLET_URL", "http://localhost:4173/email-poc")
                .parse()
                .context("Invalid WALLET_URL")?,
            gateway_url: env_or(
                "WORLD_ID_GATEWAY_URL",
                "https://gateway.id-infra.worldcoin.dev/is-valid-root",
            )
            .parse()
            .context("Invalid WORLD_ID_GATEWAY_URL")?,
            issuer_key: env::var_os("ISSUER_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| private_dir.join("issuer-key.json")),
            google_client: env::var_os("GOOGLE_CLIENT_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| private_dir.join("google-client.json")),
            private_dir,
            provekit_cli: env_or("PROVEKIT_CLI", "proof/.tools/bin/provekit-cli").into(),
            ownership_key: env_or("OWNERSHIP_KEY", "artifacts/ownership.pkv").into(),
            issuance_prover: env_or("ISSUANCE_PROVER", "artifacts/issuance.pkp").into(),
            issuance_verifier: env_or("ISSUANCE_VERIFIER", "artifacts/issuance.pkv").into(),
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for url in [&self.public_url, &self.wallet_url, &self.gateway_url] {
            ensure!(
                is_https_or_loopback_http(url),
                "Use HTTPS or a local HTTP address"
            );
            ensure!(
                url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none()
                    && url.query().is_none(),
                "Use a URL without credentials, a query, or a fragment"
            );
        }
        ensure!(
            self.public_url.path() == "/",
            "PUBLIC_URL must be an origin"
        );
        ensure!(self.provekit_cli.is_file(), "Build the proof tools first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&self.provekit_cli)
                .context("Cannot inspect PROVEKIT_CLI")?
                .permissions()
                .mode();
            ensure!(mode & 0o111 != 0, "PROVEKIT_CLI must be executable");
        }
        ensure!(
            self.ownership_key.is_file(),
            "The ownership verifier key is missing"
        );
        ensure!(
            self.issuance_prover.is_file(),
            "Build the issuance prover first"
        );
        ensure!(
            self.issuance_verifier.is_file(),
            "Build the issuance verifier first"
        );
        Ok(())
    }

    pub fn is_https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    pub fn wallet_origin(&self) -> String {
        self.wallet_url.origin().ascii_serialization()
    }

    pub fn public_origin(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn callback_url(&self) -> Url {
        self.public_url
            .join("v1/google/callback")
            .expect("static relative callback path is valid")
    }

    pub fn authorization_url(&self, enrollment_id: &str) -> Url {
        self.public_url
            .join(&format!("v1/enrollments/{enrollment_id}/authorize"))
            .expect("relative enrollment authorize path is valid")
    }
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
