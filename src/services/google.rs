use super::sessions::{Attempt, digest, now};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use email_poc_runtime::canonicalize_email;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, Jwk, JwkSet, KeyAlgorithm},
};
use reqwest::Client;
use serde::Deserialize;
use std::{
    path::Path,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub use email_poc_runtime::is_valid_domain;

const KEY_CACHE_TTL: Duration = Duration::from_secs(3600);
const MAX_TOKEN_AGE_SECS: u64 = 300;
const RSA_MODULUS_BYTES: usize = 256;

pub struct GoogleEvidence {
    pub email: String,
    pub token: String,
    pub modulus: Vec<u8>,
    pub verified_at: u64,
}

impl Drop for GoogleEvidence {
    fn drop(&mut self) {
        self.token.zeroize();
        self.email.zeroize();
    }
}

#[derive(Deserialize)]
pub struct GoogleClient {
    pub client_id: String,
    pub client_secret: String,
}

impl Drop for GoogleClient {
    fn drop(&mut self) {
        self.client_secret.zeroize();
    }
}

pub struct Google {
    pub client: GoogleClient,
    pub http: Client,
    pub token_url: Url,
    pub keys_url: Url,
    keys: Mutex<Option<(Instant, JwkSet)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoogleError {
    Token,
    Email,
}

impl Google {
    pub fn load(path: &Path, http: Client) -> anyhow::Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        #[derive(Deserialize)]
        struct ClientFile {
            installed: Option<GoogleClient>,
            web: Option<GoogleClient>,
        }
        let mut raw = std::fs::read(path)?;
        let parsed: anyhow::Result<ClientFile> =
            serde_json::from_slice(&raw).map_err(anyhow::Error::from);
        raw.zeroize();
        let data = parsed?;
        let client = data
            .installed
            .or(data.web)
            .ok_or_else(|| anyhow::anyhow!("Use a Google OAuth client file"))?;
        Ok(Some(Self::new(client, http)))
    }

    pub fn new(client: GoogleClient, http: Client) -> Self {
        Self {
            client,
            http,
            token_url: "https://oauth2.googleapis.com/token"
                .parse()
                .expect("static Google token URL is valid"),
            keys_url: "https://www.googleapis.com/oauth2/v3/certs"
                .parse()
                .expect("static Google certs URL is valid"),
            keys: Mutex::new(None),
        }
    }

    pub fn authorization_url(&self, attempt: &Attempt, callback: &Url) -> Url {
        let mut url: Url = "https://accounts.google.com/o/oauth2/v2/auth"
            .parse()
            .expect("static Google auth URL is valid");
        url.query_pairs_mut().extend_pairs([
            ("client_id", self.client.client_id.as_str()),
            ("redirect_uri", callback.as_str()),
            ("response_type", "code"),
            ("scope", "openid email"),
            ("access_type", "online"),
            ("prompt", "select_account"),
            ("state", &attempt.state),
            ("nonce", &attempt.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", &digest(&attempt.verifier)),
        ]);
        url
    }

    pub async fn exchange(
        &self,
        code: &str,
        attempt: &Attempt,
        callback: &Url,
    ) -> Result<GoogleEvidence, GoogleError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }
        let response = self
            .http
            .post(self.token_url.clone())
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", &self.client.client_id),
                ("client_secret", &self.client.client_secret),
                ("redirect_uri", callback.as_str()),
                ("code_verifier", &attempt.verifier),
            ])
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(reason = %err.without_url(), "Google token exchange request failed");
                GoogleError::Token
            })?;
        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), "Google token endpoint rejected code exchange");
            return Err(GoogleError::Token);
        }
        let mut token = Zeroizing::new(
            response
                .json::<TokenResponse>()
                .await
                .map_err(|_| {
                    tracing::warn!("Google token response body was invalid");
                    GoogleError::Token
                })?
                .id_token,
        );

        let header = decode_header(&token).map_err(|_| {
            tracing::warn!("Google ID token header was malformed");
            GoogleError::Token
        })?;
        if header.alg != Algorithm::RS256 {
            tracing::warn!(alg = ?header.alg, "Google ID token used unexpected signing algorithm");
            return Err(GoogleError::Token);
        }
        let kid = header.kid.ok_or_else(|| {
            tracing::warn!("Google ID token header omitted kid");
            GoogleError::Token
        })?;
        let jwk = self.resolve_key(&kid).await?;
        let modulus = extract_rsa2048_modulus(&jwk)?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|_| GoogleError::Token)?;
        let verified_at = now();
        let email = verify_email_at(
            &token,
            &self.client.client_id,
            &attempt.nonce,
            &key,
            verified_at,
        )?;

        Ok(GoogleEvidence {
            email,
            token: std::mem::take(&mut *token),
            modulus,
            verified_at,
        })
    }

    async fn resolve_key(&self, kid: &str) -> Result<Jwk, GoogleError> {
        let cached = self
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(fetched_at, _)| fetched_at.elapsed() < KEY_CACHE_TTL)
            .and_then(|(_, set)| set.find(kid).cloned());
        if let Some(key) = cached {
            return Ok(key);
        }

        let response = self
            .http
            .get(self.keys_url.clone())
            .send()
            .await
            .map_err(|err| {
                tracing::warn!(reason = %err.without_url(), "Google JWKS fetch failed");
                GoogleError::Token
            })?;
        if !response.status().is_success() {
            tracing::warn!(status = %response.status(), "Google JWKS endpoint returned error status");
            return Err(GoogleError::Token);
        }
        let keys = response.json::<JwkSet>().await.map_err(|_| {
            tracing::warn!("Google JWKS response body was invalid");
            GoogleError::Token
        })?;
        let key = keys.find(kid).cloned().ok_or_else(|| {
            tracing::warn!("Google JWKS did not contain signing key for token");
            GoogleError::Token
        })?;
        *self.keys.lock().unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), keys));
        Ok(key)
    }
}

fn extract_rsa2048_modulus(jwk: &Jwk) -> Result<Vec<u8>, GoogleError> {
    if jwk
        .common
        .key_algorithm
        .is_some_and(|alg| alg != KeyAlgorithm::RS256)
    {
        return Err(GoogleError::Token);
    }
    let AlgorithmParameters::RSA(rsa) = &jwk.algorithm else {
        return Err(GoogleError::Token);
    };
    if rsa.e != "AQAB" {
        return Err(GoogleError::Token);
    }
    let modulus = URL_SAFE_NO_PAD
        .decode(&rsa.n)
        .map_err(|_| GoogleError::Token)?;
    if modulus.len() != RSA_MODULUS_BYTES || modulus[0] < 0x80 {
        return Err(GoogleError::Token);
    }
    Ok(modulus)
}

pub fn verify_email(
    token: &str,
    client_id: &str,
    nonce: &str,
    key: &DecodingKey,
) -> Result<String, GoogleError> {
    verify_email_at(token, client_id, nonce, key, now())
}

/// Verifies a Google RS256 ID token at `current_time`, enforcing exact parity with the issuance circuit.
pub fn verify_email_at(
    token: &str,
    client_id: &str,
    nonce: &str,
    key: &DecodingKey,
    current_time: u64,
) -> Result<String, GoogleError> {
    #[derive(Deserialize)]
    struct Claims {
        aud: String,
        sub: String,
        iat: u64,
        exp: u64,
        nbf: Option<u64>,
        nonce: String,
        email: String,
        email_verified: bool,
        hd: Option<String>,
        azp: Option<String>,
    }

    impl Drop for Claims {
        fn drop(&mut self) {
            self.email.zeroize();
            self.sub.zeroize();
            self.nonce.zeroize();
        }
    }

    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[client_id]);
    validation.set_issuer(&["https://accounts.google.com", "accounts.google.com"]);
    validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
    validation.validate_exp = false;
    validation.validate_nbf = false;

    let claims = decode::<Claims>(token, key, &validation)
        .map_err(|_| {
            tracing::warn!("Google ID token signature or standard claims failed verification");
            GoogleError::Token
        })?
        .claims;

    if claims.aud != client_id
        || claims.sub.is_empty()
        || claims.nonce != nonce
        || claims.azp.as_deref().is_some_and(|azp| azp != client_id)
        || claims.iat > current_time
        || current_time - claims.iat > MAX_TOKEN_AGE_SECS
        || current_time >= claims.exp
        || claims.nbf.is_some_and(|nbf| nbf > current_time)
    {
        tracing::warn!("Google ID token failed validity window or binding checks");
        return Err(GoogleError::Token);
    }
    if !claims.email_verified {
        tracing::warn!("Google ID token email is not verified");
        return Err(GoogleError::Email);
    }

    canonicalize_google_email(&claims.email, claims.hd.as_deref())
}

pub fn canonicalize_google_email(email: &str, hd: Option<&str>) -> Result<String, GoogleError> {
    let (canonical, domain) = canonicalize_email(email).map_err(|_| GoogleError::Email)?;
    if domain != "gmail.com" && hd.is_none_or(str::is_empty) {
        return Err(GoogleError::Email);
    }
    Ok(canonical)
}
