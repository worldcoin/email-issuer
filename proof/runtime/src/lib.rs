pub mod credential;
pub mod email;
pub mod fixture;
pub mod ownership;
pub mod presentation;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use credential::{
    decode_credential_base64, issuance_commitment, issuance_fields, issue_credential,
    CredentialParams, IssuanceWitnessFields, IssuedCredential, PublicKeyCoords,
    CREDENTIAL_TTL_SECS, DEFAULT_SCHOOL_SCHEMA, DEFAULT_WORK_SCHEMA, ISSUANCE_NONCE_DOMAIN,
    POLICY_ID,
};
pub use eddsa_babyjubjub::EdDSAPrivateKey;
pub use email::{canonicalize_email, email_commitment, is_consumer_gmail_domain, is_valid_domain};
pub use fixture::{empty_tree_inclusion, fixture};
pub use ownership::{
    context_from_label, convert_ownership_proof, ownership_proof, CONTEXT_ENROLL_LABEL,
    CONTEXT_REISSUE_LABEL, CONTEXT_RENEW_LABEL,
};
pub use presentation::inputs;
pub use world_id_primitives::FieldElement;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        credential::DS_ISSUANCE_COMMITMENT, email::DS_EMAIL_COMMITMENT,
        presentation::DS_CREDENTIAL_AUTH,
    };
    use serde_json::Value;

    #[test]
    fn domain_separators_match_noir_circuit_constants() {
        assert_eq!(
            DS_ISSUANCE_COMMITMENT.as_field_element(),
            FieldElement::from(0x454d41494c495353554531_u128),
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
