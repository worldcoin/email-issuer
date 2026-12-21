use email_issuer::{
    requests::{Subject, Subjects},
    services::{google::GoogleEvidence, issuance::inputs, issuer::Issuer},
};
use email_poc_runtime::{
    CREDENTIAL_TTL_SECS, CredentialParams, DEFAULT_WORK_SCHEMA, EdDSAPrivateKey, FieldElement,
    credential::encode_credential_base64, decode_credential_base64, email_commitment,
};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct FixtureRequest {
    email: String,
    #[serde(default)]
    hd: Option<String>,
    token: String,
    subject: String,
    #[serde(default)]
    work_subject: Option<String>,
    #[serde(default)]
    school_subject: Option<String>,
    #[serde(default)]
    issuer_schema_id: Option<u64>,
    verified_at: u64,
    #[serde(default)]
    genesis_issued_at: Option<u64>,
    #[serde(default)]
    expires_at: Option<u64>,
    /// `(index, value)` pairs written into the claims and re-signed, to build off-policy credentials.
    #[serde(default)]
    claim_overrides: Vec<(usize, u64)>,
    /// Re-commits `claims[0]` to this email (default: `email`) and re-signs.
    #[serde(default)]
    commit_email: Option<String>,
    /// Re-commits `claims[0]` with this salt (default: the issued salt) and re-signs.
    #[serde(default)]
    commit_salt: Option<String>,
    modulus: Vec<u8>,
}

fn main() -> anyhow::Result<()> {
    let request: FixtureRequest = serde_json::from_reader(std::io::stdin())?;
    let issuer = Issuer::from_seed(Zeroizing::new([0x42; 32]));
    let subject = Subject::parse(&request.subject)?;
    let subjects = Subjects {
        work: match &request.work_subject {
            Some(value) => Some(Subject::parse(value)?),
            None if request.school_subject.is_none() => Some(subject),
            None => None,
        },
        school: request
            .school_subject
            .as_deref()
            .map(Subject::parse)
            .transpose()?,
    };
    let mut issued = issuer.issue(
        &request.email,
        CredentialParams {
            issuer_schema_id: request.issuer_schema_id.unwrap_or(DEFAULT_WORK_SCHEMA),
            subject: subject.as_field(),
            genesis_issued_at: request.genesis_issued_at.unwrap_or(request.verified_at),
            expires_at: request
                .expires_at
                .unwrap_or(request.verified_at + CREDENTIAL_TTL_SECS),
            verified_at: request.verified_at,
        },
    )?;
    let recommit = request.commit_email.is_some() || request.commit_salt.is_some();
    if recommit || !request.claim_overrides.is_empty() {
        let mut credential =
            decode_credential_base64(&issued.credential).map_err(anyhow::Error::msg)?;
        if recommit {
            let email = request.commit_email.as_deref().unwrap_or(&request.email);
            let salt = request
                .commit_salt
                .as_deref()
                .unwrap_or(&issued.email_salt)
                .parse::<FieldElement>()?;
            credential.claims[0] = email_commitment(email, salt).map_err(anyhow::Error::msg)?;
        }
        for (index, value) in request.claim_overrides {
            credential.claims[index] = FieldElement::from(value);
        }
        let credential = credential
            .sign(&EdDSAPrivateKey::from_bytes([0x42; 32]))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        issued.credential = encode_credential_base64(&credential).map_err(anyhow::Error::msg)?;
    }

    let domain = issued.domain.clone();
    let evidence = GoogleEvidence {
        email: request.email,
        hd: request.hd.unwrap_or_else(|| domain.clone()),
        domain,
        token: request.token,
        modulus: request.modulus,
        verified_at: request.verified_at,
    };
    let opening = "0x0000000000000000000000000000000000000000000000000000000000001234";
    let commitment = email_poc_runtime::issuance_commitment(&issued.credential, opening)
        .map_err(anyhow::Error::msg)?;
    let input = inputs(
        &issued,
        &evidence,
        [7; 32],
        &subjects,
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
