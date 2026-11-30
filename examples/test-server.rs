use email_issuer::{AppState, Config, server};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = Config::from_env()?;
    let address = config.listen;
    let mut state = AppState::new(config)?;
    let provider: url::Url = std::env::var("TEST_PROVIDER_URL")?.parse()?;
    let google = state
        .google
        .as_mut()
        .expect("The test client file is missing");
    google.token_url = provider.join("token")?;
    google.keys_url = provider.join("keys")?;
    if let Ok(gateway) = std::env::var("TEST_GATEWAY_URL") {
        state.ownership.gateway = gateway.parse()?;
    }
    server::run(address, state).await
}
