use email_poc_runtime::empty_tree_inclusion;
use serde_json::{json, Value};
use world_id_primitives::{decode_authenticator_pubkey, AuthenticatorPublicKeySet};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let stdin = std::io::stdin();
    let value = match std::env::args().nth(1).as_deref() {
        Some("issue") => email_poc_runtime::issue(serde_json::from_reader(stdin)?),
        Some("issue-bound") => email_poc_runtime::issue_bound(serde_json::from_reader(stdin)?)?,
        Some("issuer-public") => email_poc_runtime::issuer_public(serde_json::from_reader(stdin)?),
        Some("test-inclusion") => test_inclusion(serde_json::from_reader(stdin)?)?,
        Some("ownership") => email_poc_runtime::ownership_proof(serde_json::from_reader(stdin)?)?,
        _ => email_poc_runtime::fixture(),
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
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
