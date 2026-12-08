use email_issuer::{
    requests::Subject,
    services::{google::GoogleEvidence, issuance::inputs, issuer::Issuer},
};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct FixtureRequest {
    email: String,
    token: String,
    subject: String,
    verified_at: u64,
    modulus: Vec<u8>,
}

fn main() -> anyhow::Result<()> {
    let request: FixtureRequest = serde_json::from_reader(std::io::stdin())?;
    let directory = tempfile::tempdir()?;
    let issuer = Issuer::load(&directory.path().join("issuer-key.json"), true)?;
    let subject = Subject::parse(&request.subject)?;
    let issued = issuer.issue(&request.email, &subject, request.verified_at)?;

    let evidence = GoogleEvidence {
        email: request.email,
        token: request.token,
        modulus: request.modulus,
        verified_at: request.verified_at,
    };
    let opening = "0x0000000000000000000000000000000000000000000000000000000000001234";
    let commitment = email_poc_runtime::issuance_commitment(&issued.credential.credential, opening)
        .map_err(anyhow::Error::msg)?;
    let input = inputs(
        &issued.credential,
        &evidence,
        [7; 32],
        "issuance-test",
        opening,
        &commitment,
    )?;

    println!(
        "{}",
        json!({
            "input": toml::to_string(&input)?,
            "issued": issued,
            "opening": opening,
            "commitment": commitment,
        })
    );
    Ok(())
}
