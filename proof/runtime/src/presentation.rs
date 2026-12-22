use crate::{
    credential::{decode_credential_base64, SignatureCoords},
    email::EMAIL_MAX_LEN,
};
use ark_babyjubjub::Fq;
use eddsa_babyjubjub::EdDSAPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use world_id_primitives::{poseidon, Credential, DomainSeparator, FieldElement};

/// Domain separator for the fixture presentation circuit's authenticator challenge (`b"CARM"`).
pub(crate) const DS_CREDENTIAL_AUTH: DomainSeparator<3> = DomainSeparator::new(b"CARM");

#[derive(Deserialize)]
struct WitnessData {
    binding: Option<String>,
    issuer: Value,
    factor: FieldElement,
    credential: Value,
    email: String,
    #[serde(rename = "emailSalt")]
    email_salt: FieldElement,
    holder_commitment: Option<Value>,
    holder_blinder: Option<Value>,
    leaf_index: Option<Value>,
    account_root: Option<Value>,
    account: Option<Value>,
    holder_seed: Option<[u8; 32]>,
}

#[derive(Serialize)]
struct SignedCredentialWitness {
    claims: Vec<String>,
    associated_data_hash: String,
    genesis_issued_at: String,
    expires_at: String,
    sub_blinding_factor: String,
    id: String,
    sig: SignatureCoords,
}

/// Builds the Noir witness map for either the live World ID circuit or the standalone fixture circuit.
pub fn inputs(mut request: Value, data: Value) -> Result<Value, String> {
    let request_fields = request.as_object_mut().ok_or("Invalid proof request")?;
    // Requests that predate `genesis_issued_at_min` keep accepting any enrollment time.
    request_fields
        .entry("genesis_issued_at_min")
        .or_insert_with(|| json!("0"));
    let data: WitnessData = serde_json::from_value(data)
        .map_err(|e| format!("Invalid credential witness data: {e}"))?;
    let is_live = data.binding.as_deref() == Some("world-id");

    let credential: Credential = if is_live {
        decode_credential_base64(
            data.credential
                .as_str()
                .ok_or("Missing signed credential")?,
        )?
    } else {
        serde_json::from_value(data.credential).map_err(|e| e.to_string())?
    };

    let sig = credential.signature.as_ref().ok_or("Missing signature")?;
    let issuer_schema_id = credential.issuer_schema_id.to_string();
    let signed = SignedCredentialWitness {
        claims: credential
            .claims
            .iter()
            .map(|x| x.to_u256().to_string())
            .collect(),
        associated_data_hash: credential.associated_data_commitment.to_u256().to_string(),
        genesis_issued_at: credential.genesis_issued_at.to_string(),
        expires_at: credential.expires_at.to_string(),
        sub_blinding_factor: data.factor.to_u256().to_string(),
        id: credential.id.to_string(),
        sig: SignatureCoords::from(sig),
    };

    if data.email.len() > EMAIL_MAX_LEN {
        return Err("Email is too long".into());
    }
    let mut email = vec![0_u8; EMAIL_MAX_LEN];
    email[..data.email.len()].copy_from_slice(data.email.as_bytes());

    if is_live {
        let holder_commitment = data.holder_commitment.ok_or("Missing holder commitment")?;
        let holder_blinder = data.holder_blinder.ok_or("Missing holder blinder")?;
        let leaf_index = data.leaf_index.ok_or("Missing leaf index")?;
        return Ok(json!({
            "request": request,
            "issuer": data.issuer,
            "issuer_schema_id": issuer_schema_id,
            "holder_commitment": holder_commitment,
            "holder_blinder": holder_blinder,
            "leaf_index": leaf_index,
            "signed": signed,
            "email": email,
            "email_len": data.email.len(),
            "email_salt": data.email_salt.to_u256().to_string(),
        }));
    }

    let message = poseidon::hash(
        DS_CREDENTIAL_AUTH,
        [
            parse_decimal_field(&request, "nonce")?,
            parse_decimal_field(&request, "audience")?,
            parse_decimal_field(&request, "now")?,
        ],
    );
    let holder_seed = data
        .holder_seed
        .ok_or("The holder key is missing. Load a new credential.")?;
    let holder = EdDSAPrivateKey::from_bytes(holder_seed);
    let mut account = data.account.ok_or("Missing fixture account")?;
    account["sig"] = serde_json::to_value(SignatureCoords::from(&holder.sign(*message)))
        .map_err(|e| e.to_string())?;
    let account_root = data.account_root.ok_or("Missing fixture account root")?;

    Ok(json!({
        "request": request,
        "issuer": data.issuer,
        "issuer_schema_id": issuer_schema_id,
        "account_root": account_root,
        "account": account,
        "signed": signed,
        "email": email,
        "email_len": data.email.len(),
        "email_salt": data.email_salt.to_u256().to_string(),
    }))
}

fn parse_decimal_field(request: &Value, key: &str) -> Result<FieldElement, String> {
    request[key]
        .as_str()
        .ok_or_else(|| format!("Missing {key}"))?
        .parse::<Fq>()
        .map(FieldElement::from)
        .map_err(|_| format!("Invalid {key}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        credential::{
            issue_credential, CredentialParams, CREDENTIAL_TTL_SECS, DEFAULT_WORK_SCHEMA,
        },
        fixture::fixture,
    };

    fn sample_request() -> Value {
        json!({
            "nonce": "123",
            "audience": "456",
            "now": "1794873600",
            "domain_len": 16,
            "domain": vec![0_u8; 63],
            "disclose_email": false,
            "disclosed_email_len": 0,
            "disclosed_email": vec![0_u8; 96],
        })
    }

    #[test]
    fn builds_fixture_and_live_witness_inputs() {
        let fixture_inputs = inputs(sample_request(), fixture()).unwrap();
        assert_eq!(fixture_inputs["request"]["genesis_issued_at_min"], "0");
        assert!(fixture_inputs["account"]["sig"]["s"].is_string());
        assert_eq!(fixture_inputs["email_len"], 22);
        assert_eq!(fixture_inputs["issuer_schema_id"], "65001");
        assert_eq!(fixture_inputs["email_salt"], "987654321");

        let issuer = EdDSAPrivateKey::from_bytes([7; 32]);
        let factor = FieldElement::from(99_u64);
        let subject = Credential::compute_sub(1, factor);
        let now = 1_794_873_600;
        let email_salt = FieldElement::from(11_u64);
        let credential = issue_credential(
            &issuer,
            crate::email::email_commitment("alice@acme.example", email_salt).unwrap(),
            CredentialParams {
                issuer_schema_id: DEFAULT_WORK_SCHEMA,
                subject,
                genesis_issued_at: now,
                expires_at: now + CREDENTIAL_TTL_SECS,
                verified_at: now,
            },
        )
        .unwrap();
        let mut live = json!({
            "email": "alice@acme.example",
            "credential": credential,
            "issuer": crate::credential::PublicKeyCoords::from(&issuer.public()),
            "emailSalt": email_salt.to_string(),
        });
        live["binding"] = json!("world-id");
        live["factor"] = json!(factor.to_string());
        live["holder_commitment"] = json!(format!("0x{:064x}", 123));
        live["holder_blinder"] = json!("456");
        live["leaf_index"] = json!("1");

        let mut request = sample_request();
        request["genesis_issued_at_min"] = json!("1700000000");
        let live_inputs = inputs(request, live).unwrap();
        assert_eq!(
            live_inputs["request"]["genesis_issued_at_min"],
            "1700000000"
        );
        assert_eq!(live_inputs["leaf_index"], "1");
        assert_eq!(live_inputs["email_len"], 18);
        assert_eq!(live_inputs["email_salt"], "11");
        assert_eq!(live_inputs["issuer_schema_id"], "65001");
        assert!(live_inputs.get("account").is_none());
    }
}
