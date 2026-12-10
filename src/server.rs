use crate::{
    Config,
    error::{Error, Result},
    routes,
    services::{
        google::Google,
        issuance::Issuance,
        issuer::Issuer,
        ownership::Ownership,
        provekit::ProveKit,
        reservations::{EmailUniqueness, KeyedHashUniqueness, Reservations},
        sessions::{Sessions, now},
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
const CLEANUP_INTERVAL: Duration = Duration::from_secs(30);

pub struct AppState {
    pub config: Config,
    pub google: Option<Google>,
    pub issuer: Issuer,
    pub issuance: Issuance,
    pub ownership: Ownership,
    pub uniqueness: Arc<dyn EmailUniqueness>,
    pub reservations: Mutex<Reservations>,
    pub sessions: Mutex<Sessions>,
}

impl AppState {
    pub async fn new(config: Config) -> anyhow::Result<Self> {
        config.validate()?;

        let http = reqwest::Client::builder()
            .timeout(HTTP_CLIENT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        let require_secrets = config.requires_provisioned_secrets();
        let google = config
            .google_client
            .clone()
            .map(|client| Google::new(client, http.clone()));
        let issuer = Issuer::load_or_create(
            config.issuer_secret_signing_key.clone(),
            &config.private_dir,
            require_secrets,
        )?;
        let uniqueness = Arc::new(KeyedHashUniqueness::load_or_create(
            config.uniqueness_key.clone(),
            &config.private_dir,
            require_secrets,
        )?);
        let issuance = Issuance::new(&config).await?;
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
            uniqueness,
            reservations: Mutex::new(Reservations::default()),
            sessions: Mutex::new(Sessions::default()),
        })
    }

    pub fn lock_sessions(&self) -> MutexGuard<'_, Sessions> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn lock_reservations(&self) -> MutexGuard<'_, Reservations> {
        self.reservations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone)]
struct AllowedOrigins {
    origins: Arc<[String]>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors_origin_strings = state.config.allowed_cors_origins();
    let cors_headers: Vec<HeaderValue> = cors_origin_strings
        .iter()
        .map(|origin| {
            HeaderValue::from_str(origin).expect("validated URL produces an ASCII origin")
        })
        .collect();

    let mut allowed = cors_origin_strings;
    let public_origin = state.config.public_origin();
    if !allowed.iter().any(|existing| existing == &public_origin) {
        allowed.push(public_origin);
    }
    let origins = AllowedOrigins {
        origins: Arc::from(allowed),
    };

    routes::handler()
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(origins, check_origin))
        .layer(
            CorsLayer::new()
                .allow_origin(cors_headers)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION]),
        )
        .layer(SetResponseHeaderLayer::if_not_present(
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
    tracing::info!(
        address = %listener.local_addr()?,
        environment = state.config.environment.as_str(),
        work_schema_id = state.config.work_schema_id,
        school_schema_id = state.config.school_schema_id,
        "Email issuer is ready"
    );

    let cleaner_state = Arc::clone(&state);
    let cleanup = tokio::spawn(async move {
        let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
        loop {
            interval.tick().await;
            cleaner_state.lock_sessions().prune();
            cleaner_state.lock_reservations().prune_expired(now());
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
    if let Some(origin) = request.headers().get(header::ORIGIN) {
        let matched = origin
            .to_str()
            .is_ok_and(|value| allowed.origins.iter().any(|entry| entry == value));
        if !matched {
            tracing::warn!(
                method = %request.method(),
                path = request.uri().path(),
                "Rejected request from unapproved origin"
            );

            return Err(Error::bad_request(
                "invalid_origin",
                "Wrong request origin.",
            ));
        }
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
