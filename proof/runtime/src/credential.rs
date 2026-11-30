use crate::email::{
    claim_bytes, validate_canonical_email, DOMAIN_CLAIM_DOMAIN, EMAIL_CLAIM_DOMAIN,
};
use eddsa_babyjubjub::{EdDSAPrivateKey, EdDSAPublicKey, EdDSASignature};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use world_id_primitives::{poseidon, Credential, DomainSeparator, FieldElement};

pub const SCHEMA: u64 = 65_001;
pub const ISSUER_VERSION: u8 = 1;
pub const POLICY_ID: u64 = 1;
pub const CREDENTIAL_TTL_SECS: u64 = 86_400;

pub const ISSUANCE_NONCE_DOMAIN: &[u8] = b"world-id/email-issuance/v1";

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

#[derive(Clone, Serialize, Deserialize)]
pub struct IssuedCredential {
    pub email: String,
    pub domain: String,
    pub schema: u64,
    pub credential: String,
    pub email_salt: [u8; 32],
    pub domain_salt: [u8; 32],
    pub issuer: PublicKeyCoords,
    pub source: String,
    pub binding: String,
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

/// Computes the salted Poseidon2 commitment over a signed credential's canonical hash and issuer key.
pub fn issuance_commitment(serialized: &str, opening: &str) -> Result<String, String> {
    let credential: Credential = serde_json::from_str(serialized).map_err(|e| e.to_string())?;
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
pub fn issuance_fields(serialized: &str) -> Result<IssuanceWitnessFields, String> {
    let credential: Credential = serde_json::from_str(serialized).map_err(|e| e.to_string())?;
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

/// Signs a staging email credential for a canonical email address and non-zero World ID subject.
pub fn issue_credential(
    issuer: &EdDSAPrivateKey,
    email: &str,
    subject: FieldElement,
    verified_at: u64,
    email_salt: [u8; 32],
    domain_salt: [u8; 32],
) -> Result<IssuedCredential, String> {
    if subject == FieldElement::ZERO {
        return Err("Subject must not be zero".into());
    }
    let domain = validate_canonical_email(email)?;
    let expires_at = verified_at
        .checked_add(CREDENTIAL_TTL_SECS)
        .ok_or("Credential expiry overflow")?;

    let mut credential = Credential::new()
        .issuer_version(ISSUER_VERSION)
        .issuer_schema_id(SCHEMA)
        .subject(subject)
        .genesis_issued_at(verified_at)
        .expires_at(expires_at)
        .claim(0, &claim_bytes(EMAIL_CLAIM_DOMAIN, email, &email_salt))
        .map_err(|e| e.to_string())?
        .claim(1, &claim_bytes(DOMAIN_CLAIM_DOMAIN, domain, &domain_salt))
        .map_err(|e| e.to_string())?;
    credential.claims[2] = FieldElement::from(verified_at);
    credential.claims[3] = FieldElement::from(POLICY_ID);
    let credential = credential.sign(issuer).map_err(|e| e.to_string())?;
    let serialized = serde_json::to_string(&credential).map_err(|e| e.to_string())?;

    Ok(IssuedCredential {
        email: email.to_owned(),
        domain: domain.to_owned(),
        schema: SCHEMA,
        credential: serialized,
        email_salt,
        domain_salt,
        issuer: PublicKeyCoords::from(&issuer.public()),
        source: "google".to_owned(),
        binding: "world-id".to_owned(),
    })
}

#[derive(Deserialize)]
struct IssueBoundInput {
    email: String,
    issuer_seed: [u8; 32],
    subject: FieldElement,
    email_salt: [u8; 32],
    domain_salt: [u8; 32],
    now: u64,
}

pub fn issue_bound(data: Value) -> Result<Value, String> {
    let input: IssueBoundInput =
        serde_json::from_value(data).map_err(|e| format!("Invalid issuance input: {e}"))?;
    let issuer = EdDSAPrivateKey::from_bytes(input.issuer_seed);
    let issued = issue_credential(
        &issuer,
        &input.email,
        input.subject,
        input.now,
        input.email_salt,
        input.domain_salt,
    )?;
    serde_json::to_value(issued).map_err(|e| e.to_string())
}

pub fn issuer_public_coords(seed: [u8; 32]) -> PublicKeyCoords {
    PublicKeyCoords::from(&EdDSAPrivateKey::from_bytes(seed).public())
}

pub fn issuer_public(seed: [u8; 32]) -> Value {
    serde_json::to_value(issuer_public_coords(seed)).expect("PublicKeyCoords serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_commitment_verifies_signature_and_is_deterministic() {
        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        let subject = FieldElement::from(42_u64);
        let issued = issue_credential(
            &issuer,
            "alice@example.com",
            subject,
            1_700_000_000,
            [1; 32],
            [2; 32],
        )
        .unwrap();
        let opening = format!("0x{:064x}", 99);
        let first = issuance_commitment(&issued.credential, &opening).unwrap();
        let second = issuance_commitment(&issued.credential, &opening).unwrap();
        assert_eq!(first, second);

        let different =
            issuance_commitment(&issued.credential, &format!("0x{:064x}", 100)).unwrap();
        assert_ne!(first, different);
    }

    #[test]
    fn issue_credential_rejects_zero_subject_invalid_email_and_expiry_overflow() {
        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        let valid_subject = FieldElement::from(42_u64);

        assert!(issue_credential(
            &issuer,
            "alice@example.com",
            FieldElement::ZERO,
            1_700_000_000,
            [1; 32],
            [2; 32],
        )
        .is_err());

        assert!(issue_credential(
            &issuer,
            "alice@UPPER.COM",
            valid_subject,
            1_700_000_000,
            [1; 32],
            [2; 32],
        )
        .is_err());

        assert!(issue_credential(
            &issuer,
            "alice@example.com",
            valid_subject,
            u64::MAX,
            [1; 32],
            [2; 32],
        )
        .is_err());
    }
}
