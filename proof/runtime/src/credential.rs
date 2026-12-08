use crate::email::{pack_canonical_email_bytes, validate_canonical_email};
use base64::{engine::general_purpose::STANDARD, Engine};
use eddsa_babyjubjub::{EdDSAPrivateKey, EdDSAPublicKey, EdDSASignature};
use serde::{Deserialize, Serialize};
use world_id_primitives::{poseidon, Credential, DomainSeparator, FieldElement};

pub const DEFAULT_WORK_SCHEMA: u64 = 65_001;
pub const DEFAULT_SCHOOL_SCHEMA: u64 = 65_002;
pub const ISSUER_VERSION: u8 = 1;
pub const POLICY_ID: u64 = 1;
pub const CREDENTIAL_TTL_SECS: u64 = 31_536_000;

pub const CATEGORY_WORK: u8 = 1;
pub const CATEGORY_SCHOOL: u8 = 2;
pub const CATEGORY_BOTH: u8 = 3;

pub const ISSUANCE_NONCE_DOMAIN: &[u8] = b"world-id/email-issue/v2";

/// Domain separator for the Poseidon2 t=16 credential commitment (`b"EMAILISSUE1"`).
pub(crate) const DS_ISSUANCE_COMMITMENT: DomainSeparator<15> = DomainSeparator::new(b"EMAILISSUE1");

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
    pub category_mask: u8,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedCredential {
    pub email: String,
    pub domain: String,
    pub issuer_schema_id: u64,
    pub category_mask: u8,
    /// Standard Base64-encoded UTF-8 JSON bytes of `world_id_primitives::Credential`.
    pub credential: String,
    pub issuer: PublicKeyCoords,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuanceWitnessFields {
    pub subject: String,
    pub id: String,
    pub genesis: String,
    pub expiry: String,
    pub claims: Vec<String>,
    pub signature: SignatureCoords,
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

/// Computes the salted Poseidon2 commitment over a base64-encoded signed credential's canonical hash and issuer key.
pub fn issuance_commitment(encoded_credential: &str, opening: &str) -> Result<String, String> {
    let credential = decode_credential_base64(encoded_credential)?;
    let opening: FieldElement = opening.parse().map_err(|e| format!("{e}"))?;
    if !credential
        .verify_signature(&credential.issuer)
        .map_err(|e| e.to_string())?
    {
        return Err("Invalid credential signature".into());
    }
    let cred_hash = credential.hash().map_err(|e| e.to_string())?;
    let mut rate = [FieldElement::ZERO; 15];
    rate[0] = opening;
    rate[1] = cred_hash;
    rate[2] = credential.issuer.pk.x.into();
    rate[3] = credential.issuer.pk.y.into();
    Ok(poseidon::hash(DS_ISSUANCE_COMMITMENT, rate).to_string())
}

/// Extracts the credential witness fields expected by the Noir issuance circuit.
pub fn issuance_fields(encoded_credential: &str) -> Result<IssuanceWitnessFields, String> {
    let credential = decode_credential_base64(encoded_credential)?;
    let signature = credential
        .signature
        .as_ref()
        .ok_or("Missing credential signature")?;
    Ok(IssuanceWitnessFields {
        subject: credential.sub.to_string(),
        id: credential.id.to_string(),
        genesis: credential.genesis_issued_at.to_string(),
        expiry: credential.expires_at.to_string(),
        claims: credential.claims.iter().map(ToString::to_string).collect(),
        signature: SignatureCoords::from(signature),
    })
}

pub(crate) fn build_signed_credential(
    issuer: &EdDSAPrivateKey,
    canonical_email: &str,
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
    credential.claims[..4].copy_from_slice(&pack_canonical_email_bytes(canonical_email.as_bytes()));
    credential.claims[4] = FieldElement::from(params.verified_at);
    credential.claims[5] = FieldElement::from(u64::from(params.category_mask));
    credential.claims[6] = FieldElement::from(POLICY_ID);
    credential.sign(issuer).map_err(|e| e.to_string())
}

/// Signs an email credential for a canonical email address and non-zero World ID subject.
pub fn issue_credential(
    issuer: &EdDSAPrivateKey,
    email: &str,
    params: CredentialParams,
) -> Result<IssuedCredential, String> {
    if params.issuer_schema_id == 0 {
        return Err("Schema ID must not be zero".into());
    }
    if params.subject == FieldElement::ZERO {
        return Err("Subject must not be zero".into());
    }
    if !(CATEGORY_WORK..=CATEGORY_BOTH).contains(&params.category_mask) {
        return Err("Category bitmask must be 1, 2, or 3".into());
    }
    if params.genesis_issued_at == 0 || params.genesis_issued_at > params.verified_at {
        return Err("Invalid genesis issuance timestamp".into());
    }
    if params.expires_at <= params.verified_at
        || params.expires_at - params.verified_at > CREDENTIAL_TTL_SECS
    {
        return Err("Credential expiry is out of bounds".into());
    }
    let domain = validate_canonical_email(email)?;
    let credential = build_signed_credential(issuer, email, params, None)?;

    Ok(IssuedCredential {
        email: email.to_owned(),
        domain: domain.to_owned(),
        issuer_schema_id: params.issuer_schema_id,
        category_mask: params.category_mask,
        credential: encode_credential_base64(&credential)?,
        issuer: PublicKeyCoords::from(&issuer.public()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::email::unpack_email_claims;

    fn sample_params(now: u64) -> CredentialParams {
        CredentialParams {
            issuer_schema_id: DEFAULT_WORK_SCHEMA,
            subject: FieldElement::from(42_u64),
            genesis_issued_at: now,
            expires_at: now + CREDENTIAL_TTL_SECS,
            verified_at: now,
            category_mask: CATEGORY_WORK,
        }
    }

    #[test]
    fn credential_commitment_verifies_signature_and_claims_unpack() {
        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        let now = 1_700_000_000;
        let issued = issue_credential(&issuer, "alice@acme.example", sample_params(now)).unwrap();
        let decoded = decode_credential_base64(&issued.credential).unwrap();
        assert_eq!(decoded.issuer_schema_id, DEFAULT_WORK_SCHEMA);
        assert_eq!(
            unpack_email_claims(&decoded.claims).unwrap(),
            "alice@acme.example"
        );
        assert_eq!(decoded.claims[4], FieldElement::from(now));
        assert_eq!(
            decoded.claims[5],
            FieldElement::from(u64::from(CATEGORY_WORK))
        );
        assert_eq!(decoded.claims[6], FieldElement::from(POLICY_ID));
        assert!(decoded.claims[7..].iter().all(|c| *c == FieldElement::ZERO));

        let opening = format!("0x{:064x}", 99);
        let first = issuance_commitment(&issued.credential, &opening).unwrap();
        let second = issuance_commitment(&issued.credential, &opening).unwrap();
        assert_eq!(first, second);

        let different =
            issuance_commitment(&issued.credential, &format!("0x{:064x}", 100)).unwrap();
        assert_ne!(first, different);
    }

    #[test]
    fn issue_credential_rejects_invalid_params() {
        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        let now = 1_700_000_000;

        let mut zero_sub = sample_params(now);
        zero_sub.subject = FieldElement::ZERO;
        assert!(issue_credential(&issuer, "alice@acme.example", zero_sub).is_err());

        let mut zero_schema = sample_params(now);
        zero_schema.issuer_schema_id = 0;
        assert!(issue_credential(&issuer, "alice@acme.example", zero_schema).is_err());

        let mut bad_mask = sample_params(now);
        bad_mask.category_mask = 4;
        assert!(issue_credential(&issuer, "alice@acme.example", bad_mask).is_err());

        let mut bad_expiry = sample_params(now);
        bad_expiry.expires_at = now + CREDENTIAL_TTL_SECS + 1;
        assert!(issue_credential(&issuer, "alice@acme.example", bad_expiry).is_err());

        assert!(issue_credential(&issuer, "Alice@acme.example", sample_params(now)).is_err());
        assert!(issue_credential(&issuer, "alice+tag@acme.example", sample_params(now)).is_err());
    }
}
