use crate::error::{Error, Result};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{
    Client,
    header::{AGE, CACHE_CONTROL, HeaderMap},
};
use serde::Deserialize;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};
use url::Url;

const MAX_CACHE_TTL: Duration = Duration::from_secs(300);
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const REFRESH_AHEAD: Duration = Duration::from_secs(60);
/// A miss refetches at most this often, so unknown moduli cannot drive JWKS traffic.
const MISS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const RSA_MODULUS_BYTES: usize = 256;
const UNTRUSTED_KEY: Error = Error::unprocessable(
    "untrusted_google_key",
    "The evidence uses a key that is not a current Google signing key.",
);
const JWKS_UNAVAILABLE: Error = Error::unavailable(
    "google_keys_unavailable",
    "The Google signing keys are not available. Try again later.",
);

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Key>,
}

#[derive(Deserialize)]
struct Key {
    kty: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

/// Trusted Google signing keys from a fixed JWKS URL. Tokens never choose the URL.
///
/// A key qualifies when it is RSA, RS256 (or unlabeled), for signatures (or unlabeled),
/// exponent 65537, and a 2048-bit modulus. The cache refreshes on a miss (at most every
/// 30 seconds) and fails closed.
pub struct TrustedKeys {
    url: Url,
    http: Client,
    cache: RwLock<Option<CachedKeys>>,
    refresh: Mutex<()>,
}

#[derive(Clone)]
struct CachedKeys {
    fetched: Instant,
    ttl: Duration,
    moduli: Vec<String>,
}

impl CachedKeys {
    fn contains(&self, modulus: &str) -> bool {
        self.moduli.iter().any(|known| known == modulus)
    }
}

fn cache_ttl(headers: &HeaderMap) -> Duration {
    let mut ttl = MAX_CACHE_TTL;
    for header in headers.get_all(CACHE_CONTROL) {
        let Ok(value) = header.to_str() else {
            return Duration::ZERO;
        };
        for directive in value.split(',').map(str::trim) {
            let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
            match name.trim().to_ascii_lowercase().as_str() {
                "no-cache" | "no-store" => return Duration::ZERO,
                "max-age" => ttl = ttl.min(Duration::from_secs(value.trim().parse().unwrap_or(0))),
                _ => (),
            }
        }
    }
    let age = headers
        .get(AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    ttl.saturating_sub(Duration::from_secs(age))
}

impl TrustedKeys {
    pub fn new(url: Url, http: Client) -> Self {
        Self {
            url,
            http,
            cache: RwLock::new(None),
            refresh: Mutex::new(()),
        }
    }

    pub async fn refresh_in_background(&self) {
        let mut interval = tokio::time::interval(REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if self.refresh_if_due().await.is_err() {
                tracing::warn!("Cannot refresh Google signing keys; cache expiry unchanged");
            }
        }
    }

    async fn refresh_if_due(&self) -> Result<()> {
        let _refresh = self.refresh.lock().await;
        if let Some(keys) = self.cache.read().await.as_ref() {
            let age = keys.fetched.elapsed();
            if age < REFRESH_INTERVAL || keys.ttl.saturating_sub(age) > REFRESH_AHEAD {
                return Ok(());
            }
        }
        self.refresh_cache().await.map(|_| ())
    }

    /// Accepts `modulus` (JWK `n`, base64url without padding) only if a trusted key has it.
    pub async fn check(&self, modulus: &str) -> Result<()> {
        // Fresh hits need not wait for a network request. Coalesce concurrent misses.
        if let Some(result) = self.cached_check(modulus).await {
            return result;
        }
        let _refresh = self.refresh.lock().await;
        if let Some(result) = self.cached_check(modulus).await {
            return result;
        }
        let keys = self.refresh_cache().await?;
        if keys.contains(modulus) {
            Ok(())
        } else {
            Err(UNTRUSTED_KEY)
        }
    }

    async fn cached_check(&self, modulus: &str) -> Option<Result<()>> {
        if let Some(keys) = self.cache.read().await.as_ref()
            && keys.fetched.elapsed() < keys.ttl
        {
            if keys.contains(modulus) {
                return Some(Ok(()));
            }
            if keys.fetched.elapsed() < MISS_REFRESH_COOLDOWN {
                return Some(Err(UNTRUSTED_KEY));
            }
        }
        None
    }

    async fn refresh_cache(&self) -> Result<CachedKeys> {
        let keys = self.fetch().await?;
        if keys.moduli.is_empty() {
            // A valid set with no usable keys supersedes all previously trusted keys.
            *self.cache.write().await = None;
            return Err(JWKS_UNAVAILABLE);
        }
        *self.cache.write().await = (!keys.ttl.is_zero()).then(|| keys.clone());
        Ok(keys)
    }

    async fn fetch(&self) -> Result<CachedKeys> {
        let response = self
            .http
            .get(self.url.clone())
            .header(CACHE_CONTROL, "no-cache")
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|err| {
                tracing::warn!(reason = %err.without_url(), "Google JWKS fetch failed");
                JWKS_UNAVAILABLE
            })?;
        let ttl = cache_ttl(response.headers());
        let set: KeySet = response.json().await.map_err(|_| {
            tracing::warn!("Google JWKS response was invalid");
            JWKS_UNAVAILABLE
        })?;
        let moduli: Vec<_> = set.keys.into_iter().filter_map(trusted_modulus).collect();
        Ok(CachedKeys {
            fetched: Instant::now(),
            ttl,
            moduli,
        })
    }
}

fn trusted_modulus(key: Key) -> Option<String> {
    let usable = key.kty == "RSA"
        && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
        && key
            .key_use
            .as_deref()
            .is_none_or(|key_use| key_use == "sig")
        && key.e.as_deref() == Some("AQAB");
    let n = key.n.filter(|_| usable)?;
    let bytes = URL_SAFE_NO_PAD.decode(&n).ok()?;
    (bytes.len() == RSA_MODULUS_BYTES && bytes[0] >= 0x80 && URL_SAFE_NO_PAD.encode(&bytes) == n)
        .then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_respects_google_freshness_and_age() {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, "max-age=3600".parse().unwrap());
        assert_eq!(cache_ttl(&headers), Duration::from_secs(300));
        headers.insert(
            CACHE_CONTROL,
            "public, max-age=120, must-revalidate".parse().unwrap(),
        );
        headers.insert(AGE, "90".parse().unwrap());
        assert_eq!(cache_ttl(&headers), Duration::from_secs(30));
        headers.append(CACHE_CONTROL, "no-store".parse().unwrap());
        assert_eq!(cache_ttl(&headers), Duration::ZERO);
    }

    #[tokio::test]
    async fn background_rotation_replaces_keys_and_outages_never_extend_trust() {
        use axum::{Json, Router, routing::get};
        use std::sync::{
            Arc,
            atomic::{AtomicU8, Ordering},
        };

        let generation = Arc::new(AtomicU8::new(0x80));
        let current = generation.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/keys", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/keys",
            get(move || {
                let byte = current.load(Ordering::Relaxed);
                async move {
                    if byte == 0 {
                        return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                    }
                    Ok(Json(serde_json::json!({"keys": [{
                        "kty": "RSA", "e": "AQAB", "n": URL_SAFE_NO_PAD.encode([byte; 256])
                    }]})))
                }
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let keys = TrustedKeys::new(url.parse().unwrap(), Client::new());
        let old = URL_SAFE_NO_PAD.encode([0x80; 256]);
        let new = URL_SAFE_NO_PAD.encode([0x81; 256]);
        keys.check(&old).await.unwrap();
        generation.store(0x81, Ordering::Relaxed);
        assert_eq!(keys.check(&new).await, Err(UNTRUSTED_KEY));
        keys.cache.write().await.as_mut().unwrap().fetched -= Duration::from_secs(241);
        keys.refresh_if_due().await.unwrap();
        assert_eq!(keys.check(&old).await, Err(UNTRUSTED_KEY));
        keys.check(&new).await.unwrap();

        generation.store(0, Ordering::Relaxed);
        keys.cache.write().await.as_mut().unwrap().fetched -= Duration::from_secs(241);
        assert_eq!(keys.refresh_if_due().await, Err(JWKS_UNAVAILABLE));
        keys.check(&new).await.unwrap();
        keys.cache.write().await.as_mut().unwrap().fetched -= Duration::from_secs(59);
        assert_eq!(keys.check(&new).await, Err(JWKS_UNAVAILABLE));
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires Google's live JWKS endpoint"]
    async fn live_google_keys() {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();
        let keys = TrustedKeys::new(
            "https://www.googleapis.com/oauth2/v3/certs"
                .parse()
                .unwrap(),
            http,
        );
        let current = keys.fetch().await.unwrap();
        keys.check(&current.moduli[0]).await.unwrap();
        assert_eq!(
            keys.check(&URL_SAFE_NO_PAD.encode([0x80; 256])).await,
            Err(UNTRUSTED_KEY)
        );
    }
}
