use crate::email::{email_commitment, validate_canonical_email};
use base64::{engine::general_purpose::STANDARD, Engine};
use eddsa_babyjubjub::{EdDSAPrivateKey, EdDSAPublicKey, EdDSASignature};
use serde::{Deserialize, Serialize};
use world_id_primitives::{Credential, CredentialVersion, FieldElement};

pub const DEFAULT_WORK_SCHEMA: u64 = 65_001;
pub const DEFAULT_SCHOOL_SCHEMA: u64 = 65_002;
pub const ISSUER_VERSION: u8 = 1;
pub const POLICY_ID: u64 = 1;
pub const CREDENTIAL_TTL_SECS: u64 = 31_536_000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCoords {
    pub x: String,
    pub y: String,
}

impl From<&EdDSAPublicKey> for PublicKeyCoords {
    fn from(key: &EdDSAPublicKey) -> Self {
        Self {
            x: key.pk.x.to_string(),
            y: key.pk.y.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureCoords {
    pub s: String,
    pub r: [String; 2],
}

impl From<&EdDSASignature> for SignatureCoords {
    fn from(sig: &EdDSASignature) -> Self {
        Self {
            s: sig.s.to_string(),
            r: [sig.r.x.to_string(), sig.r.y.to_string()],
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CredentialParams {
    pub issuer_schema_id: u64,
    pub subject: FieldElement,
    pub genesis_issued_at: u64,
    pub expires_at: u64,
    pub verified_at: u64,
}

/// Encodes a signed World ID `Credential` using the standard World ID 4.0 issuer wire format
/// (standard Base64 of UTF-8 JSON bytes).
pub fn encode_credential_base64(credential: &Credential) -> Result<String, String> {
    let bytes = serde_json::to_vec(credential).map_err(|e| e.to_string())?;
    Ok(STANDARD.encode(bytes))
}

/// Decodes a standard Base64-encoded UTF-8 JSON World ID `Credential`.
pub fn decode_credential_base64(encoded: &str) -> Result<Credential, String> {
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|e| format!("Invalid base64 credential: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("Invalid credential JSON: {e}"))
}

pub(crate) fn build_signed_credential(
    issuer: &EdDSAPrivateKey,
    commitment: FieldElement,
    params: CredentialParams,
    fixed_id: Option<u64>,
) -> Result<Credential, String> {
    let mut credential = Credential::new()
        .issuer_version(ISSUER_VERSION)
        .issuer_schema_id(params.issuer_schema_id)
        .subject(params.subject)
        .genesis_issued_at(params.genesis_issued_at)
        .expires_at(params.expires_at);
    if let Some(id) = fixed_id {
        credential = credential.id(id);
    }
    credential.claims[0] = commitment;
    credential.claims[1] = FieldElement::from(params.verified_at);
    credential.claims[2] = FieldElement::from(POLICY_ID);
    credential.sign(issuer).map_err(|e| e.to_string())
}

/// Signs an email credential whose `claims[0]` is the salted email commitment `commitment`.
///
/// The issuer never sees the email or the salt. The evidence proof binds `commitment` to the
/// signed Google account. Returns the standard Base64 UTF-8 JSON credential encoding.
pub fn issue_credential(
    issuer: &EdDSAPrivateKey,
    commitment: FieldElement,
    params: CredentialParams,
) -> Result<String, String> {
    if params.issuer_schema_id == 0 {
        return Err("Schema ID must not be zero".into());
    }
    if params.subject == FieldElement::ZERO {
        return Err("Subject must not be zero".into());
    }
    if commitment == FieldElement::ZERO {
        return Err("Email commitment must not be zero".into());
    }
    if params.genesis_issued_at == 0 || params.genesis_issued_at > params.verified_at {
        return Err("Invalid genesis issuance timestamp".into());
    }
    if params.expires_at <= params.verified_at
        || params.expires_at - params.verified_at > CREDENTIAL_TTL_SECS
    {
        return Err("Credential expiry is out of bounds".into());
    }
    encode_credential_base64(&build_signed_credential(issuer, commitment, params, None)?)
}

/// What the holder expects in a credential returned for its own evidence.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExpectedCredential {
    pub credential: String,
    pub issuer: PublicKeyCoords,
    pub issuer_schema_id: u64,
    pub subject: FieldElement,
    pub email: String,
    pub email_salt: FieldElement,
    pub verified_at: u64,
}

/// Checks a returned credential against the opening the holder keeps: the issuer key and
/// signature, version, schema, subject, times, and the Policy v1 claim layout with
/// `claims[0] = email_commitment(email, email_salt)`.
pub fn check_credential(expected: &ExpectedCredential) -> Result<Credential, String> {
    let credential = decode_credential_base64(&expected.credential)?;
    if PublicKeyCoords::from(&credential.issuer) != expected.issuer {
        return Err("The credential has another issuer key".into());
    }
    if !credential
        .verify_signature(&credential.issuer)
        .map_err(|e| e.to_string())?
    {
        return Err("Invalid credential signature".into());
    }
    let commitment = email_commitment(&expected.email, expected.email_salt)?;
    let layout_ok = credential.claims.len() == Credential::MAX_CLAIMS
        && credential.claims[0] == commitment
        && credential.claims[1] == FieldElement::from(expected.verified_at)
        && credential.claims[2] == FieldElement::from(POLICY_ID)
        && credential.claims[3..]
            .iter()
            .all(|c| *c == FieldElement::ZERO);
    if credential.issuer_schema_id != expected.issuer_schema_id
        || credential.sub != expected.subject
        || !matches!(credential.version, CredentialVersion::V1)
        || credential.issuer_version != ISSUER_VERSION
        || credential.associated_data_commitment != FieldElement::ZERO
        || !layout_ok
    {
        return Err("The credential does not match the request".into());
    }
    if credential.genesis_issued_at == 0
        || credential.genesis_issued_at > expected.verified_at
        || credential.expires_at <= expected.verified_at
        || credential.expires_at - expected.verified_at > CREDENTIAL_TTL_SECS
    {
        return Err("The credential times are out of bounds".into());
    }
    validate_canonical_email(&expected.email)?;
    Ok(credential)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_params(now: u64) -> CredentialParams {
        CredentialParams {
            issuer_schema_id: DEFAULT_WORK_SCHEMA,
            subject: FieldElement::from(42_u64),
            genesis_issued_at: now,
            expires_at: now + CREDENTIAL_TTL_SECS,
            verified_at: now,
        }
    }

    fn sign(salt: u64, params: CredentialParams) -> Result<String, String> {
        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        let commitment = email_commitment("alice@acme.example", FieldElement::from(salt))?;
        issue_credential(&issuer, commitment, params)
    }

    fn expected(credential: String, now: u64) -> ExpectedCredential {
        ExpectedCredential {
            credential,
            issuer: PublicKeyCoords::from(&EdDSAPrivateKey::from_bytes([7; 32]).public()),
            issuer_schema_id: DEFAULT_WORK_SCHEMA,
            subject: FieldElement::from(42_u64),
            email: "alice@acme.example".into(),
            email_salt: FieldElement::from(5_u64),
            verified_at: now,
        }
    }

    #[test]
    fn holder_accepts_its_credential_and_rejects_a_wrong_opening() {
        let now = 1_700_000_000;
        let credential = sign(5, sample_params(now)).unwrap();
        let decoded = check_credential(&expected(credential.clone(), now)).unwrap();
        assert_eq!(decoded.claims[1], FieldElement::from(now));
        assert_eq!(decoded.claims[2], FieldElement::from(POLICY_ID));

        let mut wrong_salt = expected(credential.clone(), now);
        wrong_salt.email_salt = FieldElement::from(6_u64);
        assert!(check_credential(&wrong_salt).is_err());
        let mut wrong_email = expected(credential.clone(), now);
        wrong_email.email = "bob@acme.example".into();
        assert!(check_credential(&wrong_email).is_err());
        let mut wrong_schema = expected(credential.clone(), now);
        wrong_schema.issuer_schema_id = DEFAULT_SCHOOL_SCHEMA;
        assert!(check_credential(&wrong_schema).is_err());
        let mut wrong_issuer = expected(credential, now);
        wrong_issuer.issuer = PublicKeyCoords::from(&EdDSAPrivateKey::from_bytes([8; 32]).public());
        assert!(check_credential(&wrong_issuer).is_err());
    }

    #[test]
    fn issue_credential_rejects_invalid_params() {
        let now = 1_700_000_000;
        let mut zero_sub = sample_params(now);
        zero_sub.subject = FieldElement::ZERO;
        assert!(sign(5, zero_sub).is_err());

        let mut zero_schema = sample_params(now);
        zero_schema.issuer_schema_id = 0;
        assert!(sign(5, zero_schema).is_err());

        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        assert!(issue_credential(&issuer, FieldElement::ZERO, sample_params(now)).is_err());

        let mut bad_expiry = sample_params(now);
        bad_expiry.expires_at = now + CREDENTIAL_TTL_SECS + 1;
        assert!(sign(5, bad_expiry).is_err());
    }
}
