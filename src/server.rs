use crate::{
    Config,
    error::{Error, Result},
    routes,
    services::{
        google::Google, issuance::Issuance, issuer::Issuer, ownership::Ownership,
        provekit::ProveKit, sessions::Sessions,
    },
};
use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, header},
    middleware::{self, Next},
    response::Response,
};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tower_http::{cors::CorsLayer, set_header::SetResponseHeaderLayer};

const MAX_REQUEST_BODY_BYTES: usize = 2_000_000;
const HTTP_CLIENT_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

pub struct AppState {
    pub config: Config,
    pub google: Option<Google>,
    pub issuer: Issuer,
    pub issuance: Issuance,
    pub ownership: Ownership,
    pub sessions: Mutex<Sessions>,
}

impl AppState {
    pub fn new(config: Config) -> anyhow::Result<Self> {
        config.validate()?;

        let http = reqwest::Client::builder()
            .timeout(HTTP_CLIENT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let google = Google::load(&config.google_client, http.clone())?;
        anyhow::ensure!(
            google.is_some() || !config.is_https(),
            "The Google client file {} is missing. Deployed issuers cannot issue without it; \
             mount it from the secret store and set GOOGLE_CLIENT_FILE.",
            config.google_client.display()
        );
        // Only loopback demos may create their own key; an HTTPS deployment must be provisioned.
        let issuer = Issuer::load(&config.issuer_key, !config.is_https())?;
        let issuance = Issuance::new(&config)?;
        let ownership = Ownership {
            provekit: ProveKit::new(config.provekit_cli.clone()),
            verifier: config.ownership_key.clone(),
            gateway: config.gateway_url.clone(),
            http,
        };

        Ok(Self {
            config,
            google,
            issuer,
            issuance,
            ownership,
            sessions: Mutex::new(Sessions::default()),
        })
    }

    pub fn lock_sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone)]
struct AllowedOrigins {
    wallet: Arc<str>,
    public: Arc<str>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let wallet_origin = state.config.wallet_origin();
    let cors_origin = HeaderValue::from_str(&wallet_origin)
        .expect("validated wallet URL produces an ASCII origin");
    let origins = AllowedOrigins {
        wallet: Arc::from(wallet_origin),
        public: Arc::from(state.config.public_origin()),
    };

    routes::handler()
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(origins, check_origin))
        .layer(
            CorsLayer::new()
                .allow_origin(cors_origin)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]),
        )
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .with_state(state)
}

pub async fn run(address: SocketAddr, state: AppState) -> anyhow::Result<()> {
    let state = Arc::new(state);
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(address = %listener.local_addr()?, "Email issuer is ready");

    let cleaner_state = Arc::clone(&state);
    let cleanup = tokio::spawn(async move {
        let mut interval = tokio::time::interval(SESSION_CLEANUP_INTERVAL);
        loop {
            interval.tick().await;
            cleaner_state.lock_sessions().prune();
        }
    });

    let result = axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown())
        .await;
    cleanup.abort();

    Ok(result?)
}

async fn check_origin(
    State(allowed): State<AllowedOrigins>,
    request: Request,
    next: Next,
) -> Result<Response> {
    if let Some(origin) = request.headers().get(header::ORIGIN)
        && origin != allowed.wallet.as_ref()
        && origin != allowed.public.as_ref()
    {
        tracing::warn!(
            method = %request.method(),
            path = request.uri().path(),
            "Rejected request from unapproved origin"
        );

        return Err(Error::bad_request("Wrong request origin."));
    }

    Ok(next.run(request).await)
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("Cannot watch SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
