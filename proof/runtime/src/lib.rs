pub mod credential;
pub mod email;
pub mod evidence;
pub mod fixture;
pub mod ownership;
pub mod presentation;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use credential::{
    check_credential, decode_credential_base64, issue_credential, CredentialParams,
    ExpectedCredential, PublicKeyCoords, CREDENTIAL_TTL_SECS, DEFAULT_SCHOOL_SCHEMA,
    DEFAULT_WORK_SCHEMA, POLICY_ID,
};
pub use eddsa_babyjubjub::EdDSAPrivateKey;
pub use email::{
    canonicalize_email, email_commitment, email_digest, is_consumer_gmail_domain, is_valid_domain,
};
pub use evidence::{
    evidence_digest, evidence_witness, oidc_nonce, ownership_context, replay_tag,
    subject_commitment, EvidenceProof, EvidenceStatement, EvidenceWitnessRequest,
};
pub use fixture::{empty_tree_inclusion, fixture};
pub use ownership::{
    convert_ownership_proof, encode_ownership_proof, ownership_proof, ownership_witness,
    OwnershipWitnessRequest,
};
pub use presentation::inputs;
pub use world_id_primitives::FieldElement;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        email::{DS_EMAIL_COMMITMENT, DS_EMAIL_DIGEST},
        presentation::DS_CREDENTIAL_AUTH,
    };
    use serde_json::Value;

    #[test]
    fn domain_separators_match_noir_circuit_constants() {
        assert_eq!(
            DS_EMAIL_DIGEST.as_field_element(),
            FieldElement::from(0x454d41494c44494745535431_u128),
        );
        assert_eq!(
            DS_EMAIL_COMMITMENT.as_field_element(),
            FieldElement::from(0x454d41494c434f4d4d495431_u128),
        );
        assert_eq!(
            DS_CREDENTIAL_AUTH.as_field_element(),
            FieldElement::from(1_128_354_381_u64),
        );
    }

    #[test]
    fn fixture_matches_committed_artifact() {
        let expected: Value =
            serde_json::from_str(include_str!("../../../artifacts/fixture.json")).unwrap();
        assert_eq!(fixture(), expected);
    }
}
