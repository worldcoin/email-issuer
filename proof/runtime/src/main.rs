//! Local email credential runtime: reads one JSON request on stdin and writes JSON on stdout.
//!
//! The TypeScript client SDK and the local demo call these commands. None of them sends data
//! anywhere; the client decides what leaves the device.

use email_poc_runtime::{
    check_credential, empty_tree_inclusion, encode_ownership_proof, evidence_digest,
    evidence_witness, ownership::ProveKitProofJson, ownership_context, ownership_witness,
    EvidenceProof, EvidenceStatement, FieldElement,
};
use serde::Deserialize;
use serde_json::{json, Value};
use world_id_primitives::{decode_authenticator_pubkey, AuthenticatorPublicKeySet, Credential};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stdin = std::io::stdin();
    let value = match std::env::args().nth(1).as_deref() {
        Some("test-inclusion") => test_inclusion(serde_json::from_reader(stdin)?)?,
        Some("ownership") => email_poc_runtime::ownership_proof(serde_json::from_reader(stdin)?)?,
        Some("evidence-witness") => {
            serde_json::to_value(evidence_witness(serde_json::from_reader(stdin)?)?)?
        }
        Some("evidence-statement") => evidence_statement(serde_json::from_reader(stdin)?)?,
        Some("ownership-context") => context(serde_json::from_reader(stdin)?)?,
        Some("ownership-witness") => {
            serde_json::to_value(ownership_witness(serde_json::from_reader(stdin)?)?)?
        }
        Some("ownership-encode") => encode(serde_json::from_reader(stdin)?)?,
        Some("check-credential") => {
            serde_json::to_value(check_credential(&serde_json::from_reader(stdin)?)?)?
        }
        Some("test-subject") => test_subject(serde_json::from_reader(stdin)?)?,
        _ => email_poc_runtime::fixture(),
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn evidence_statement(proof: EvidenceProof) -> Result<Value, String> {
    let statement = EvidenceStatement::from_public_inputs(&proof.public_inputs)?;
    let digest = evidence_digest(&proof)?;
    Ok(json!({ "statement": statement, "evidenceDigest": hex(&digest) }))
}

fn context(data: Value) -> Result<Value, Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request {
        deployment: String,
        operation: String,
        issuer_schema_id: u64,
        evidence_digest: String,
    }
    let request: Request = serde_json::from_value(data)?;
    let digest: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&request.evidence_digest[2 * i..2 * i + 2], 16))
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| "Invalid evidence digest")?;
    let context = ownership_context(
        &request.deployment,
        &request.operation,
        request.issuer_schema_id,
        &digest,
    );
    Ok(json!({ "context": context }))
}

fn encode(data: Value) -> Result<Value, Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    struct Request {
        proof: ProveKitProofJson,
        root: FieldElement,
    }
    let request: Request = serde_json::from_value(data)?;
    Ok(json!({ "proof": encode_ownership_proof(&request.proof, request.root)? }))
}

fn test_subject(data: Value) -> Result<Value, Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Request {
        leaf_index: u64,
        factor: FieldElement,
    }
    let request: Request = serde_json::from_value(data)?;
    Ok(json!({ "subject": Credential::compute_sub(request.leaf_index, request.factor) }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn test_inclusion(data: Value) -> Result<Value, Box<dyn std::error::Error>> {
    let encoded_keys = data["authenticator_pubkeys"]
        .as_array()
        .ok_or("Missing test keys")?;
    let mut keys = Vec::with_capacity(encoded_keys.len());
    for encoded in encoded_keys {
        keys.push(decode_authenticator_pubkey(serde_json::from_value(
            encoded.clone(),
        )?)?);
    }
    let key_set = AuthenticatorPublicKeySet::new(keys)?;
    let leaf = data["leaf_index"].as_u64().ok_or("Missing test leaf")?;
    let (root, siblings) = empty_tree_inclusion(&key_set, leaf);

    Ok(json!({
        "root": root,
        "leaf_index": format!("0x{leaf:x}"),
        "siblings": siblings,
        "authenticator_pubkeys": key_set,
    }))
}

#[cfg(test)]
mod tests {
    #[test]
    fn registry_keys_accept_short_hex_encoding() {
        for seed in 0..128 {
            let key = email_poc_runtime::EdDSAPrivateKey::from_bytes([seed; 32]).public();
            let bytes = key.to_compressed_bytes().unwrap();
            let padded: String = bytes
                .iter()
                .rev()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let compact = padded.trim_start_matches('0');
            if compact.len() == padded.len() {
                continue;
            }
            let input = |hex: &str| serde_json::json!({"authenticator_pubkeys": [format!("0x{hex}")], "leaf_index": 1});
            let expected = super::test_inclusion(input(&padded)).unwrap();
            let actual = super::test_inclusion(input(compact)).unwrap();
            assert_eq!(actual, expected);
            return;
        }
        panic!("The test seeds did not produce a short public key");
    }
}
