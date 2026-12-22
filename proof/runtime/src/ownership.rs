use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use world_id_primitives::FieldElement;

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

/// A local WIP-103 test authenticator account: one key in an otherwise empty registry tree.
///
/// Wallets build this witness from their real registry inclusion proof; this helper exists so the
/// end-to-end tests and the local demo produce a real ownership proof without a live registry.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestAccount {
    pub holder_seed: [u8; 32],
    pub leaf_index: u64,
    /// Credential blinding factor for one schema; `sub = H(leaf_index, factor)`.
    pub factor: FieldElement,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnershipWitnessRequest {
    pub account: TestAccount,
    pub nonce: FieldElement,
    pub context: FieldElement,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnershipWitness {
    pub prover_toml: String,
    pub root: FieldElement,
    pub subject: FieldElement,
}

/// Signs the WIP-103 message and builds the `ownership-proof` circuit witness.
pub fn ownership_witness(request: OwnershipWitnessRequest) -> Result<OwnershipWitness, String> {
    use crate::{credential::PublicKeyCoords, fixture::empty_tree_inclusion};
    use world_id_primitives::{
        poseidon::{self, ds},
        AuthenticatorPublicKeySet, Credential, MAX_AUTHENTICATOR_KEYS,
    };

    if request.nonce == FieldElement::ZERO || request.context == FieldElement::ZERO {
        return Err("Nonce and context must not be zero".into());
    }
    let account = &request.account;
    if account.leaf_index == 0 {
        return Err("Leaf index must not be zero".into());
    }
    let holder = eddsa_babyjubjub::EdDSAPrivateKey::from_bytes(account.holder_seed);
    let key_set =
        AuthenticatorPublicKeySet::new(vec![holder.public()]).map_err(|e| e.to_string())?;
    let (root, siblings) = empty_tree_inclusion(&key_set, account.leaf_index);
    let subject = Credential::compute_sub(account.leaf_index, account.factor);
    let message = poseidon::hash(
        ds::OWNERSHIP_PROOF,
        [subject, request.nonce, request.context],
    );
    let signature = holder.sign(*message);

    #[derive(Serialize)]
    struct Signature {
        s: String,
        r: [String; 2],
    }
    #[derive(Serialize)]
    struct Account {
        user_pk: Vec<PublicKeyCoords>,
        pk_index: String,
        sig: Signature,
        leaf_index: String,
        siblings: Vec<String>,
    }
    #[derive(Serialize)]
    struct Inputs {
        account: Account,
        commitment_blinder: String,
    }
    #[derive(Serialize)]
    struct Witness {
        merkle_root: String,
        nonce: String,
        expected_commitment: String,
        context: String,
        inputs: Inputs,
    }
    let user_pk = (0..MAX_AUTHENTICATOR_KEYS)
        .map(|index| {
            key_set.get(index).map_or_else(
                || PublicKeyCoords {
                    x: "0".to_owned(),
                    y: "1".to_owned(),
                },
                PublicKeyCoords::from,
            )
        })
        .collect();
    let witness = Witness {
        merkle_root: root.to_string(),
        nonce: request.nonce.to_string(),
        expected_commitment: subject.to_string(),
        context: request.context.to_string(),
        inputs: Inputs {
            account: Account {
                user_pk,
                pk_index: "0".into(),
                sig: Signature {
                    s: signature.s.to_string(),
                    r: [signature.r.x.to_string(), signature.r.y.to_string()],
                },
                leaf_index: account.leaf_index.to_string(),
                siblings: siblings.iter().map(ToString::to_string).collect(),
            },
            commitment_blinder: account.factor.to_string(),
        },
    };
    Ok(OwnershipWitness {
        prover_toml: toml::to_string(&witness).map_err(|e| e.to_string())?,
        root,
        subject,
    })
}

/// Encodes a `provekit-cli` ownership proof as the WalletKit wire format:
/// standard Base64 of CBOR `{proof: {narg_string, hints}, merkle_root}`.
pub fn encode_ownership_proof(
    proof: &ProveKitProofJson,
    root: FieldElement,
) -> Result<String, String> {
    use ciborium::value::Value as Cbor;
    let bytes = |text: &str| {
        STANDARD
            .decode(text)
            .map_err(|e| format!("Invalid proof: {e}"))
    };
    let value = Cbor::Map(vec![
        (
            Cbor::Text("proof".into()),
            Cbor::Map(vec![
                (
                    Cbor::Text("narg_string".into()),
                    Cbor::Bytes(bytes(&proof.whir_r1cs_proof.narg_string)?),
                ),
                (
                    Cbor::Text("hints".into()),
                    Cbor::Bytes(bytes(&proof.whir_r1cs_proof.hints)?),
                ),
            ]),
        ),
        (
            Cbor::Text("merkle_root".into()),
            Cbor::serialized(&root).map_err(|e| e.to_string())?,
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).map_err(|e| e.to_string())?;
    Ok(STANDARD.encode(out))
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
