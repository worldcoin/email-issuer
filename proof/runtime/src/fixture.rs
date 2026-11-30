use crate::{
    credential::{PublicKeyCoords, ISSUER_VERSION, POLICY_ID, SCHEMA},
    email::{claim_bytes, DOMAIN_CLAIM_DOMAIN, EMAIL_CLAIM_DOMAIN},
};
use eddsa_babyjubjub::EdDSAPrivateKey;
use serde::Deserialize;
use serde_json::{json, Value};
use world_id_primitives::{
    poseidon, AuthenticatorPublicKeySet, Credential, FieldElement, MAX_AUTHENTICATOR_KEYS,
    TREE_DEPTH,
};

pub const EMAIL: &str = "alice@research.example";
pub const DOMAIN: &str = "research.example";

#[derive(Deserialize)]
pub struct IssueInput {
    pub email: String,
    pub domain: String,
    pub issuer_seed: [u8; 32],
    pub holder_seed: [u8; 32],
    pub factor: FieldElement,
    pub email_salt: [u8; 32],
    pub domain_salt: [u8; 32],
    pub now: u64,
    pub expires_at: u64,
}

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
    issue(IssueInput {
        email: EMAIL.into(),
        domain: DOMAIN.into(),
        issuer_seed: [0x42; 32],
        holder_seed: [0x24; 32],
        factor: FieldElement::from(123_456_789_u64),
        email_salt: [17; 32],
        domain_salt: [29; 32],
        now: 1_794_873_600,
        expires_at: 1_924_992_000,
    })
}

pub fn issue(input: IssueInput) -> Value {
    let issuer = EdDSAPrivateKey::from_bytes(input.issuer_seed);
    let holder = EdDSAPrivateKey::from_bytes(input.holder_seed);
    let holder_pk = holder.public();
    let leaf_index = 1_u64;

    let mut credential = Credential::new()
        .id(1)
        .issuer_version(ISSUER_VERSION)
        .issuer_schema_id(SCHEMA)
        .subject(Credential::compute_sub(leaf_index, input.factor))
        .genesis_issued_at(input.now)
        .expires_at(input.expires_at)
        .claim(
            0,
            &claim_bytes(EMAIL_CLAIM_DOMAIN, &input.email, &input.email_salt),
        )
        .expect("email claim is non-empty")
        .claim(
            1,
            &claim_bytes(DOMAIN_CLAIM_DOMAIN, &input.domain, &input.domain_salt),
        )
        .expect("domain claim is non-empty");
    credential.claims[2] = FieldElement::from(input.now);
    credential.claims[3] = FieldElement::from(POLICY_ID);
    let credential = credential.sign(&issuer).expect("credential hashes cleanly");

    let key_set = AuthenticatorPublicKeySet::new(vec![holder_pk]).expect("single key fits key set");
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
        "email": input.email,
        "domain": input.domain,
        "schema": SCHEMA,
        "credential": credential,
        "factor": input.factor.to_string(),
        "issuer": PublicKeyCoords::from(&issuer.public()),
        "account_root": (*root).to_string(),
        "account": {
            "user_pk": user_pk,
            "pk_index": "0",
            "leaf_index": leaf_index.to_string(),
            "siblings": siblings.map(|s| (*s).to_string()),
        },
        "email_salt": input.email_salt,
        "domain_salt": input.domain_salt,
        "holder_seed": input.holder_seed,
    })
}
