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
    let format = std::env::var("LOG_FORMAT")
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty());
    match format.as_deref() {
        None | Some("plain") => logs.init(),
        Some("json") => logs.json().init(),
        Some(other) => anyhow::bail!("Invalid LOG_FORMAT '{other}'; expected 'plain' or 'json'"),
    }

    let config = Config::from_env()?;
    let address = config.listen;
    let state = AppState::new(config).await?;

    server::run(address, state).await
}
