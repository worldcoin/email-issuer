use email_issuer::{AppState, Config, server};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "email_issuer=info".into()),
        )
        .init();

    let config = Config::from_env()?;
    let address = config.listen;
    let state = AppState::new(config).await?;

    server::run(address, state).await
}
