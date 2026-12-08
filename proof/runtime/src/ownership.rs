use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use world_id_primitives::FieldElement;

pub const CONTEXT_ENROLL_LABEL: &[u8] = b"email-issuer:enroll:v1";
pub const CONTEXT_RENEW_LABEL: &[u8] = b"email-issuer:renew:v1";
pub const CONTEXT_REISSUE_LABEL: &[u8] = b"email-issuer:reissue:v1";

/// Encodes a short WIP-103 §3.4 domain-separation label (1..=31 bytes) as a big-endian `FieldElement`.
pub fn context_from_label(label: &[u8]) -> Result<FieldElement, String> {
    if label.is_empty() || label.len() > 31 {
        return Err("WIP-103 context label must be 1..=31 bytes".into());
    }
    let mut be = [0_u8; 32];
    be[32 - label.len()..].copy_from_slice(label);
    let value =
        FieldElement::from_be_bytes(&be).expect("<=31-byte label fits in BN254 scalar field");
    if value == FieldElement::ZERO {
        return Err("WIP-103 context must not be zero".into());
    }
    Ok(value)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WhirR1csProofJson {
    pub narg_string: String,
    pub hints: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ProveKitProofJson {
    pub public_inputs: Vec<String>,
    pub whir_r1cs_proof: WhirR1csProofJson,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ConvertedOwnershipProof {
    pub root: FieldElement,
    pub proof: ProveKitProofJson,
}

/// Decodes a base64-encoded CBOR WIP-103 ownership proof into ProveKit verifier JSON format.
///
/// Public inputs are ordered `[merkle_root, nonce, subject, context]` per WIP-103 §3.
pub fn convert_ownership_proof(
    encoded_proof: &str,
    subject: FieldElement,
    nonce: FieldElement,
    context: FieldElement,
) -> Result<ConvertedOwnershipProof, String> {
    if subject == FieldElement::ZERO || nonce == FieldElement::ZERO || context == FieldElement::ZERO
    {
        return Err("Subject, nonce, and context must not be zero".into());
    }

    #[derive(Deserialize)]
    struct Transcript {
        narg_string: Vec<u8>,
        hints: Vec<u8>,
    }
    #[derive(Deserialize)]
    struct RawOwnershipProof {
        proof: Transcript,
        merkle_root: FieldElement,
    }

    let bytes = STANDARD
        .decode(encoded_proof)
        .map_err(|e| format!("Invalid base64 proof: {e}"))?;
    let decoded: RawOwnershipProof =
        ciborium::from_reader(bytes.as_slice()).map_err(|e| format!("Invalid CBOR proof: {e}"))?;

    let public = [decoded.merkle_root, nonce, subject, context];
    let public_inputs = public.iter().map(encode_little_endian_hex).collect();

    Ok(ConvertedOwnershipProof {
        root: decoded.merkle_root,
        proof: ProveKitProofJson {
            public_inputs,
            whir_r1cs_proof: WhirR1csProofJson {
                narg_string: STANDARD.encode(decoded.proof.narg_string),
                hints: STANDARD.encode(decoded.proof.hints),
            },
        },
    })
}

#[derive(Deserialize)]
struct OwnershipProofInput {
    proof: String,
    nonce: FieldElement,
    subject: FieldElement,
    context: FieldElement,
}

pub fn ownership_proof(data: Value) -> Result<Value, String> {
    let input: OwnershipProofInput =
        serde_json::from_value(data).map_err(|e| format!("Invalid ownership proof input: {e}"))?;
    let converted =
        convert_ownership_proof(&input.proof, input.subject, input.nonce, input.context)?;
    serde_json::to_value(converted).map_err(|e| e.to_string())
}

fn encode_little_endian_hex(element: &FieldElement) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in element.to_u256().to_le_bytes::<32>() {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn convert_ownership_proof_enforces_wip103_nonzero_public_inputs() {
        let one = FieldElement::from(1_u64);
        assert!(convert_ownership_proof("AAAA", FieldElement::ZERO, one, one).is_err());
        assert!(convert_ownership_proof("AAAA", one, FieldElement::ZERO, one).is_err());
        assert!(convert_ownership_proof("AAAA", one, one, FieldElement::ZERO).is_err());
        assert!(convert_ownership_proof("!!!", one, one, one).is_err());
    }

    #[test]
    fn convert_ownership_proof_orders_public_inputs_per_wip103() {
        #[derive(Serialize)]
        struct Transcript<'a> {
            narg_string: &'a [u8],
            hints: &'a [u8],
        }
        #[derive(Serialize)]
        struct Raw<'a> {
            proof: Transcript<'a>,
            merkle_root: FieldElement,
        }

        let root = FieldElement::from(0x0102_u64);
        let subject = FieldElement::from(0x0304_u64);
        let nonce = FieldElement::from(0x0506_u64);
        let context = FieldElement::from(0x0708_u64);
        let mut cbor = Vec::new();
        ciborium::into_writer(
            &Raw {
                proof: Transcript {
                    narg_string: b"narg",
                    hints: b"hints",
                },
                merkle_root: root,
            },
            &mut cbor,
        )
        .unwrap();

        let converted =
            convert_ownership_proof(&STANDARD.encode(cbor), subject, nonce, context).unwrap();
        assert_eq!(converted.root, root);
        assert_eq!(converted.proof.public_inputs.len(), 4);
        assert!(converted.proof.public_inputs[0].starts_with("0201"));
        assert!(converted.proof.public_inputs[1].starts_with("0605"));
        assert!(converted.proof.public_inputs[2].starts_with("0403"));
        assert!(converted.proof.public_inputs[3].starts_with("0807"));
        assert_eq!(converted.proof.whir_r1cs_proof.narg_string, "bmFyZw==");
        assert_eq!(converted.proof.whir_r1cs_proof.hints, "aGludHM=");
    }
}
