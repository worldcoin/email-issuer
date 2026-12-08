use email_issuer::{AppState, Config, server};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();

    let logs = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "email_issuer=info".into()),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()));
    // Log collectors in deployments parse one JSON object per line.
    if std::env::var("LOG_FORMAT").as_deref() == Ok("json") {
        logs.json().init();
    } else {
        logs.init();
    }

    let config = Config::from_env()?;
    let address = config.listen;
    let state = AppState::new(config)?;

    server::run(address, state).await
}
