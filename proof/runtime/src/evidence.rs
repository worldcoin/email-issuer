//! Client-side Google email evidence: the OIDC nonce binding, the `proof/evidence` witness, and
//! the typed public statement that the issuer reads from the proof.
//!
//! The Rust issuer and the TypeScript client both use this module, so the nonce, digest,
//! statement layout, and evidence digest bytes are identical on both sides.

use crate::email::{
    canonicalize_email, email_commitment, email_digest, is_consumer_gmail_domain, is_valid_domain,
    DOMAIN_MAX_LEN,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use world_id_primitives::FieldElement;

/// 23-byte label of the nonce preimage `label || work_commitment || school_commitment || secret`.
pub const NONCE_LABEL: &[u8; 23] = b"world-id/email-nonce/v1";
/// Label of the SHA-256 evidence digest that the WIP-103 context binds.
pub const EVIDENCE_DIGEST_LABEL: &[u8] = b"world-id/email-evidence/v1";
/// Label of the WIP-103 context derived from the evidence digest.
pub const OWNERSHIP_CONTEXT_LABEL: &[u8] = b"world-id/email-ownership/v1";

const MAX_HEADER_BYTES: usize = 256;
const MAX_PAYLOAD_BYTES: usize = 1024;
const MAX_AUD_BYTES: usize = 119;
const RSA_BYTES: usize = 256;
const BARRETT_LIMBS: usize = 18;
const BARRETT_LIMB_BYTES: usize = 15;
const BARRETT_SHIFT_BITS: usize = 4102;
/// Public inputs of `proof/evidence` in declaration order:
/// modulus (256), client_id_hash (32), work/school commitments, verified_at,
/// expires_at (4), domain (63) + len, hd (63) + len, commitment, digest, replay_tag.
pub const PUBLIC_INPUT_COUNT: usize = 256 + 32 + 4 + 64 + 64 + 3;

/// Commits a schema and subject to a nonce slot. The issuer checks its opening outside the circuit.
pub fn subject_commitment(
    schema_id: u64,
    subject: FieldElement,
    opening: &[u8; 32],
) -> FieldElement {
    let mut hasher = Sha256::new();
    hasher.update(b"world-id/email-slot/v1");
    hasher.update(schema_id.to_be_bytes());
    hasher.update(subject.to_be_bytes());
    hasher.update(opening);
    replay_tag(&hasher.finalize().into())
}

/// Returns the SHA-256 nonce digest and the 43-character base64url `nonce` the client sends to
/// Google. An absent slot is `FieldElement::ZERO`.
pub fn oidc_nonce(
    work_commitment: FieldElement,
    school_commitment: FieldElement,
    secret: &[u8; 32],
) -> ([u8; 32], String) {
    let mut hasher = Sha256::new();
    hasher.update(NONCE_LABEL);
    hasher.update(work_commitment.to_be_bytes());
    hasher.update(school_commitment.to_be_bytes());
    hasher.update(secret);
    let digest: [u8; 32] = hasher.finalize().into();
    (digest, URL_SAFE_NO_PAD.encode(digest))
}

/// Replay tag: the first 31 bytes of the nonce digest as a big-endian field element.
pub fn replay_tag(nonce_digest: &[u8; 32]) -> FieldElement {
    let mut be = [0_u8; 32];
    be[1..].copy_from_slice(&nonce_digest[..31]);
    FieldElement::from_be_bytes(&be).expect("31 bytes fit in the BN254 field")
}

/// The public statement of one `proof/evidence` proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceStatement {
    /// Google RSA-2048 modulus, base64url without padding (the JWK `n` encoding).
    pub modulus: String,
    /// Lowercase hex SHA-256 of the OAuth client ID (`aud`).
    pub client_id_hash: String,
    pub work_commitment: FieldElement,
    pub school_commitment: FieldElement,
    pub verified_at: u64,
    pub expires_at: u64,
    pub domain: String,
    pub hd: String,
    /// Salted email commitment `c`, signed as `claims[0]`.
    pub commitment: FieldElement,
    /// Deterministic email digest. Anyone can recompute it from a guessed address.
    pub digest: FieldElement,
    pub replay_tag: FieldElement,
}

impl EvidenceStatement {
    /// Decodes the ProveKit `public_inputs` (64 lowercase hex digits, little-endian each).
    pub fn from_public_inputs(inputs: &[String]) -> Result<Self, String> {
        if inputs.len() != PUBLIC_INPUT_COUNT {
            return Err("Wrong number of public inputs".into());
        }
        let fields = inputs
            .iter()
            .map(|entry| decode_le_hex(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let mut cursor = fields.into_iter();
        let mut take = |n: usize| cursor.by_ref().take(n).collect::<Vec<_>>();

        let modulus = to_bytes(&take(RSA_BYTES))?;
        let client_id_hash = to_bytes(&take(32))?;
        let numbers = take(4);
        let domain = to_bytes(&take(DOMAIN_MAX_LEN))?;
        let domain_len = to_u64(&take(1)[0])?;
        let hd = to_bytes(&take(DOMAIN_MAX_LEN))?;
        let hd_len = to_u64(&take(1)[0])?;
        let tail = take(3);

        Ok(Self {
            modulus: URL_SAFE_NO_PAD.encode(&modulus),
            client_id_hash: hex(&client_id_hash),
            work_commitment: numbers[0],
            school_commitment: numbers[1],
            verified_at: to_u64(&numbers[2])?,
            expires_at: to_u64(&numbers[3])?,
            domain: padded_ascii(&domain, domain_len)?,
            hd: padded_ascii(&hd, hd_len)?,
            commitment: tail[0],
            digest: tail[1],
            replay_tag: tail[2],
        })
    }

    /// Encodes the statement back into ProveKit `public_inputs`.
    pub fn to_public_inputs(&self) -> Result<Vec<String>, String> {
        let modulus = URL_SAFE_NO_PAD
            .decode(&self.modulus)
            .map_err(|_| "Invalid modulus encoding")?;
        let client_id_hash = unhex(&self.client_id_hash)?;
        if modulus.len() != RSA_BYTES || client_id_hash.len() != 32 {
            return Err("Invalid statement bytes".into());
        }
        let mut fields: Vec<FieldElement> = Vec::with_capacity(PUBLIC_INPUT_COUNT);
        fields.extend(modulus.iter().map(|&b| FieldElement::from(u64::from(b))));
        fields.extend(
            client_id_hash
                .iter()
                .map(|&b| FieldElement::from(u64::from(b))),
        );
        fields.extend([
            self.work_commitment,
            self.school_commitment,
            FieldElement::from(self.verified_at),
            FieldElement::from(self.expires_at),
        ]);
        for value in [&self.domain, &self.hd] {
            if value.len() > DOMAIN_MAX_LEN {
                return Err("Domain is too long".into());
            }
            let mut padded = [0_u8; DOMAIN_MAX_LEN];
            padded[..value.len()].copy_from_slice(value.as_bytes());
            fields.extend(padded.iter().map(|&b| FieldElement::from(u64::from(b))));
            fields.push(FieldElement::from(value.len() as u64));
        }
        fields.extend([self.commitment, self.digest, self.replay_tag]);
        Ok(fields.iter().map(encode_le_hex).collect())
    }
}

/// ProveKit proof JSON, as written by `provekit-cli prove` and read by `provekit-cli verify`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceProof {
    pub public_inputs: Vec<String>,
    pub whir_r1cs_proof: WhirProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WhirProof {
    pub narg_string: String,
    pub hints: String,
}

/// SHA-256 over the public inputs and the decoded proof bytes, each length-prefixed.
///
/// The WIP-103 context binds this digest, so the ownership proof covers this exact evidence.
pub fn evidence_digest(proof: &EvidenceProof) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_DIGEST_LABEL);
    hasher.update((proof.public_inputs.len() as u64).to_be_bytes());
    for input in &proof.public_inputs {
        hasher.update(decode_le_hex(input)?.to_be_bytes());
    }
    for part in [
        &proof.whir_r1cs_proof.narg_string,
        &proof.whir_r1cs_proof.hints,
    ] {
        let bytes = STANDARD
            .decode(part)
            .map_err(|_| "Invalid proof encoding")?;
        if STANDARD.encode(&bytes) != *part {
            return Err("Noncanonical proof encoding".into());
        }
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
    }
    Ok(hasher.finalize().into())
}

/// WIP-103 `context` for one credential request: the first 31 bytes of
/// `SHA-256(label || deployment || operation || schema || evidence_digest)`, big-endian, never zero.
pub fn ownership_context(
    deployment: &str,
    operation: &str,
    issuer_schema_id: u64,
    evidence_digest: &[u8; 32],
) -> FieldElement {
    let mut hasher = Sha256::new();
    hasher.update(OWNERSHIP_CONTEXT_LABEL);
    for part in [deployment.as_bytes(), operation.as_bytes()] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.update(issuer_schema_id.to_be_bytes());
    hasher.update(evidence_digest);
    let digest: [u8; 32] = hasher.finalize().into();
    let tag = replay_tag(&digest);
    if tag == FieldElement::ZERO {
        FieldElement::from(1_u64)
    } else {
        tag
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceWitnessRequest {
    /// The Google ID token. It stays on the client.
    pub token: String,
    /// JWK `n` of the trusted Google key that signed the token.
    pub modulus: String,
    pub client_id: String,
    pub work_commitment: FieldElement,
    pub school_commitment: FieldElement,
    /// The 32-byte nonce secret as 64 lowercase hex digits.
    pub nonce_secret: String,
    pub email_salt: FieldElement,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceWitness {
    /// `Prover.toml` for `provekit-cli prove`. It holds the token and the salt.
    pub prover_toml: String,
    /// The statement the proof will have.
    pub statement: EvidenceStatement,
    /// Canonical email address, for the opening the client keeps.
    pub email: String,
}

#[derive(Serialize)]
struct BoundedBytes {
    storage: Vec<u8>,
    len: usize,
}

#[derive(Serialize)]
struct ProverInput {
    modulus: Vec<u8>,
    client_id_hash: Vec<u8>,
    work_commitment: String,
    school_commitment: String,
    verified_at: String,
    expires_at: String,
    domain: Vec<u8>,
    domain_len: usize,
    hd: Vec<u8>,
    hd_len: usize,
    commitment: String,
    digest: String,
    replay_tag: String,
    header: BoundedBytes,
    payload: BoundedBytes,
    rsa_signature: Vec<u8>,
    redc: Vec<String>,
    nonce_secret: Vec<u8>,
    email_salt: String,
}

/// Builds the `proof/evidence` witness and the statement it proves.
///
/// This checks the claims the circuit checks, so a bad token fails here with a clear message.
/// It does not check the RSA signature; the client verifies the token against trusted Google keys
/// before calling this, and the circuit verifies the signature again.
pub fn evidence_witness(request: EvidenceWitnessRequest) -> Result<EvidenceWitness, String> {
    let work = request.work_commitment;
    let school = request.school_commitment;
    if work == FieldElement::ZERO && school == FieldElement::ZERO {
        return Err("At least one slot commitment must be nonzero".into());
    }
    if request.email_salt == FieldElement::ZERO {
        return Err("The email salt must not be zero".into());
    }
    if request.client_id.is_empty() || request.client_id.len() > MAX_AUD_BYTES {
        return Err("Unsupported client ID length".into());
    }
    let secret: [u8; 32] = unhex(&request.nonce_secret)?
        .try_into()
        .map_err(|_| "The nonce secret must be 32 bytes")?;

    let mut parts = request.token.split('.');
    let (Some(raw_header), Some(raw_payload), Some(raw_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("Invalid token".into());
    };
    let header = URL_SAFE_NO_PAD
        .decode(raw_header)
        .map_err(|_| "Invalid token")?;
    let payload = URL_SAFE_NO_PAD
        .decode(raw_payload)
        .map_err(|_| "Invalid token")?;
    let signature = URL_SAFE_NO_PAD
        .decode(raw_sig)
        .map_err(|_| "Invalid token")?;
    if header.len() > MAX_HEADER_BYTES
        || payload.len() > MAX_PAYLOAD_BYTES
        || signature.len() != RSA_BYTES
        || URL_SAFE_NO_PAD.encode(&header) != raw_header
        || URL_SAFE_NO_PAD.encode(&payload) != raw_payload
    {
        return Err("The token is outside the supported proof format".into());
    }
    let modulus = URL_SAFE_NO_PAD
        .decode(&request.modulus)
        .map_err(|_| "Invalid modulus")?;
    if modulus.len() != RSA_BYTES || modulus[0] < 0x80 {
        return Err("The Google key must be RSA-2048".into());
    }

    let claims: Value = serde_json::from_slice(&payload).map_err(|_| "Invalid token payload")?;
    let string = |key: &str| claims.get(key).and_then(Value::as_str);
    let number = |key: &str| claims.get(key).and_then(Value::as_u64);
    let (nonce_digest, expected_nonce) = oidc_nonce(work, school, &secret);
    if !matches!(
        string("iss"),
        Some("https://accounts.google.com" | "accounts.google.com")
    ) || string("aud") != Some(request.client_id.as_str())
        || claims
            .get("azp")
            .is_some_and(|azp| azp.as_str() != Some(&request.client_id))
        || string("sub").is_none_or(str::is_empty)
        || claims.get("email_verified") != Some(&Value::Bool(true))
        || string("nonce") != Some(expected_nonce.as_str())
    {
        return Err("The token claims do not match this sign-in".into());
    }
    let (Some(iat), Some(exp)) = (number("iat"), number("exp")) else {
        return Err("The token has no valid times".into());
    };
    if iat >= exp
        || claims
            .get("nbf")
            .is_some_and(|nbf| nbf.as_u64().is_none_or(|n| n > iat))
    {
        return Err("The token has no valid times".into());
    }
    let (email, domain) = canonicalize_email(string("email").ok_or("The token has no email")?)?;
    let hd = string("hd")
        .filter(|hd| !hd.is_empty())
        .ok_or("The account is not a Google Workspace account")?
        .to_ascii_lowercase();
    if is_consumer_gmail_domain(&domain) || !is_valid_domain(&hd) {
        return Err("The account is not a Google Workspace account".into());
    }

    let client_id_hash: [u8; 32] = Sha256::digest(request.client_id.as_bytes()).into();
    let statement = EvidenceStatement {
        modulus: request.modulus.clone(),
        client_id_hash: hex(&client_id_hash),
        work_commitment: work,
        school_commitment: school,
        verified_at: iat,
        expires_at: exp,
        domain: domain.clone(),
        hd: hd.clone(),
        commitment: email_commitment(&email, request.email_salt)?,
        digest: email_digest(&email)?,
        replay_tag: replay_tag(&nonce_digest),
    };

    let pad = |value: &str| {
        let mut bytes = value.as_bytes().to_vec();
        bytes.resize(DOMAIN_MAX_LEN, 0);
        bytes
    };
    let bounded = |mut bytes: Vec<u8>, max: usize| {
        let len = bytes.len();
        bytes.resize(max, 0);
        BoundedBytes {
            storage: bytes,
            len,
        }
    };
    let input = ProverInput {
        modulus: modulus.clone(),
        client_id_hash: client_id_hash.to_vec(),
        work_commitment: work.to_string(),
        school_commitment: school.to_string(),
        verified_at: iat.to_string(),
        expires_at: exp.to_string(),
        domain: pad(&domain),
        domain_len: domain.len(),
        hd: pad(&hd),
        hd_len: hd.len(),
        commitment: statement.commitment.to_string(),
        digest: statement.digest.to_string(),
        replay_tag: statement.replay_tag.to_string(),
        header: bounded(header, MAX_HEADER_BYTES),
        payload: bounded(payload, MAX_PAYLOAD_BYTES),
        rsa_signature: signature,
        redc: barrett_redc(&modulus),
        nonce_secret: secret.to_vec(),
        email_salt: request.email_salt.to_string(),
    };
    Ok(EvidenceWitness {
        prover_toml: toml::to_string(&input).map_err(|e| e.to_string())?,
        statement,
        email,
    })
}

/// Noir bignum's 18-limb Barrett parameter `2^4102 / modulus` as decimal limbs.
fn barrett_redc(modulus: &[u8]) -> Vec<String> {
    let redc = (BigUint::from(1_u8) << BARRETT_SHIFT_BITS) / BigUint::from_bytes_be(modulus);
    let mut bytes = redc.to_bytes_le();
    bytes.resize(BARRETT_LIMBS * BARRETT_LIMB_BYTES, 0);
    bytes
        .chunks(BARRETT_LIMB_BYTES)
        .map(|limb| BigUint::from_bytes_le(limb).to_string())
        .collect()
}

pub(crate) fn encode_le_hex(element: &FieldElement) -> String {
    let mut le = element.to_be_bytes();
    le.reverse();
    hex(&le)
}

fn decode_le_hex(entry: &str) -> Result<FieldElement, String> {
    if entry.len() != 64
        || !entry
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Invalid public input encoding".into());
    }
    let mut be: [u8; 32] = unhex(entry)?.try_into().expect("64 hex digits");
    be.reverse();
    FieldElement::from_be_bytes(&be).map_err(|_| "Public input is outside the field".into())
}

fn to_u64(value: &FieldElement) -> Result<u64, String> {
    let be = value.to_be_bytes();
    if be[..24].iter().any(|&b| b != 0) {
        return Err("Public input is not a u64".into());
    }
    Ok(u64::from_be_bytes(be[24..].try_into().expect("8 bytes")))
}

fn to_bytes(values: &[FieldElement]) -> Result<Vec<u8>, String> {
    values
        .iter()
        .map(|value| {
            let n = to_u64(value)?;
            u8::try_from(n).map_err(|_| "Public input is not a byte".to_string())
        })
        .collect()
}

fn padded_ascii(bytes: &[u8], len: u64) -> Result<String, String> {
    let len = usize::try_from(len).map_err(|_| "Invalid length")?;
    if len == 0 || len > bytes.len() || bytes[len..].iter().any(|&b| b != 0) {
        return Err("Invalid padded domain".into());
    }
    let value = std::str::from_utf8(&bytes[..len]).map_err(|_| "Invalid domain")?;
    if !is_valid_domain(value) {
        return Err("Invalid domain".into());
    }
    Ok(value.to_owned())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(value: &str) -> Result<Vec<u8>, String> {
    if value.len() % 2 != 0 {
        return Err("Invalid hex".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| "Invalid hex".to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> EvidenceStatement {
        EvidenceStatement {
            modulus: URL_SAFE_NO_PAD.encode([0x80; 256]),
            client_id_hash: "ab".repeat(32),
            work_commitment: FieldElement::from(5_u64),
            school_commitment: FieldElement::from(7_u64),
            verified_at: 1_700_000_000,
            expires_at: 1_700_003_600,
            domain: "stanford.example".into(),
            hd: "stanford.example".into(),
            commitment: FieldElement::from(11_u64),
            digest: FieldElement::from(13_u64),
            replay_tag: FieldElement::from(17_u64),
        }
    }

    #[test]
    fn statement_round_trips_through_public_inputs() {
        let statement = sample();
        let inputs = statement.to_public_inputs().unwrap();
        assert_eq!(inputs.len(), PUBLIC_INPUT_COUNT);
        assert_eq!(
            EvidenceStatement::from_public_inputs(&inputs).unwrap(),
            statement
        );
    }

    #[test]
    fn statement_rejects_bytes_out_of_range_and_dirty_padding() {
        let mut inputs = sample().to_public_inputs().unwrap();
        inputs[0] = encode_le_hex(&FieldElement::from(256_u64));
        assert!(EvidenceStatement::from_public_inputs(&inputs).is_err());

        let mut inputs = sample().to_public_inputs().unwrap();
        // The byte just after "stanford.example" in the domain array.
        inputs[256 + 32 + 4 + 16] = encode_le_hex(&FieldElement::from(u64::from(b'x')));
        assert!(EvidenceStatement::from_public_inputs(&inputs).is_err());

        let inputs = sample().to_public_inputs().unwrap();
        assert!(EvidenceStatement::from_public_inputs(&inputs[1..]).is_err());
    }

    #[test]
    fn subject_commitment_uses_big_endian_fields_and_first_31_digest_bytes() {
        let slot = subject_commitment(0x0102_0304_0506_0708, FieldElement::from(7_u64), &[9; 32]);
        assert_eq!(
            hex(&slot.to_be_bytes()),
            "008d619148f61d628cf08a88e8fbab7054f9ca4ee67403d686fc68b312135c9d"
        );
    }

    #[test]
    fn nonce_binds_each_slot_position_and_the_secret() {
        let a = FieldElement::from(1_u64);
        let b = FieldElement::from(2_u64);
        let (digest, nonce) = oidc_nonce(a, b, &[9; 32]);
        assert_eq!(nonce.len(), 43);
        assert_ne!(oidc_nonce(b, a, &[9; 32]).0, digest);
        assert_ne!(oidc_nonce(a, FieldElement::ZERO, &[9; 32]).0, digest);
        assert_ne!(oidc_nonce(a, b, &[8; 32]).0, digest);
    }
}
