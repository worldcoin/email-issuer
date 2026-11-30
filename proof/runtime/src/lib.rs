pub mod credential;
pub mod email;
pub mod fixture;
pub mod ownership;
pub mod presentation;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use credential::{
    issuance_commitment, issuance_fields, issue_bound, issue_credential, issuer_public,
    issuer_public_coords, IssuanceWitnessFields, IssuedCredential, PublicKeyCoords,
    SignatureCoords, CREDENTIAL_TTL_SECS, ISSUANCE_NONCE_DOMAIN, ISSUER_VERSION, POLICY_ID, SCHEMA,
};
pub use eddsa_babyjubjub::{EdDSAPrivateKey, EdDSAPublicKey, EdDSASignature};
pub use email::{
    canonicalize_email, claim_bytes, is_valid_domain, validate_canonical_email,
    DOMAIN_CLAIM_DOMAIN, DOMAIN_MAX_LEN, EMAIL_CLAIM_DOMAIN, EMAIL_MAX_LEN,
};
pub use fixture::{empty_tree_inclusion, fixture, issue, IssueInput, DOMAIN, EMAIL};
pub use ownership::{
    convert_ownership_proof, ownership_proof, ConvertedOwnershipProof, ProveKitProofJson,
    WhirR1csProofJson,
};
pub use presentation::inputs;
pub use world_id_primitives::{FieldElement, TREE_DEPTH};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{credential::DS_ISSUANCE_COMMITMENT, presentation::DS_CREDENTIAL_AUTH};
    use serde_json::Value;

    #[test]
    fn domain_separators_match_noir_circuit_constants() {
        assert_eq!(
            DS_ISSUANCE_COMMITMENT.as_field_element(),
            FieldElement::from(0x454d41494c495353554531_u128),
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
