use crate::credential::{
    build_signed_credential, CredentialParams, PublicKeyCoords, DEFAULT_WORK_SCHEMA,
};
use crate::email::email_commitment;
use eddsa_babyjubjub::EdDSAPrivateKey;
use serde_json::{json, Value};
use world_id_primitives::{
    poseidon, AuthenticatorPublicKeySet, Credential, FieldElement, MAX_AUTHENTICATOR_KEYS,
    TREE_DEPTH,
};

const FIXTURE_EMAIL: &str = "alice@research.example";
const FIXTURE_DOMAIN: &str = "research.example";

/// Computes the Merkle root and sibling path for a single leaf in an otherwise empty depth-30 tree.
pub fn empty_tree_inclusion(
    keys: &AuthenticatorPublicKeySet,
    leaf_index: u64,
) -> (FieldElement, [FieldElement; TREE_DEPTH]) {
    let mut siblings = [FieldElement::ZERO; TREE_DEPTH];
    for i in 1..TREE_DEPTH {
        let zero_node = siblings[i - 1];
        siblings[i] = poseidon::compress(zero_node, zero_node);
    }
    let mut root = FieldElement::from(keys.leaf_hash());
    for (i, &sibling) in siblings.iter().enumerate() {
        root = if (leaf_index >> i) & 1 == 1 {
            poseidon::compress(sibling, root)
        } else {
            poseidon::compress(root, sibling)
        };
    }
    (root, siblings)
}

pub fn fixture() -> Value {
    let issuer = EdDSAPrivateKey::from_bytes([0x42; 32]);
    let holder_seed = [0x24; 32];
    let holder = EdDSAPrivateKey::from_bytes(holder_seed);
    let factor = FieldElement::from(123_456_789_u64);
    let leaf_index = 1_u64;
    let now = 1_794_873_600;
    let email_salt = FieldElement::from(987_654_321_u64);

    let credential = build_signed_credential(
        &issuer,
        email_commitment(FIXTURE_EMAIL, email_salt).expect("fixture email is canonical"),
        CredentialParams {
            issuer_schema_id: DEFAULT_WORK_SCHEMA,
            subject: Credential::compute_sub(leaf_index, factor),
            genesis_issued_at: now,
            expires_at: 1_924_992_000,
            verified_at: now,
        },
        Some(1),
    )
    .expect("fixture credential signs cleanly");

    let key_set =
        AuthenticatorPublicKeySet::new(vec![holder.public()]).expect("single key fits key set");
    let (root, siblings) = empty_tree_inclusion(&key_set, leaf_index);
    let user_pk: Vec<PublicKeyCoords> = (0..MAX_AUTHENTICATOR_KEYS)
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

    json!({
        "email": FIXTURE_EMAIL,
        "domain": FIXTURE_DOMAIN,
        "issuerSchemaId": DEFAULT_WORK_SCHEMA,
        "emailSalt": email_salt.to_string(),
        "credential": credential,
        "factor": factor.to_string(),
        "issuer": PublicKeyCoords::from(&issuer.public()),
        "account_root": (*root).to_string(),
        "account": {
            "user_pk": user_pk,
            "pk_index": "0",
            "leaf_index": leaf_index.to_string(),
            "siblings": siblings.map(|s| (*s).to_string()),
        },
        "holder_seed": holder_seed,
    })
}
