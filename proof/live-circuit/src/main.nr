use email_claims::{EMAIL_MAX, Request, verify};
use world_id_components::{
    credential,
    types::{CredentialInputs, PublicKey},
};

fn main(
    request: pub Request,
    issuer: pub PublicKey,
    issuer_schema_id: pub Field,
    holder_commitment: pub Field,
    leaf_index: Field,
    holder_blinder: Field,
    signed: CredentialInputs,
    email: [u8; EMAIL_MAX],
    email_len: u32,
    email_salt: Field,
) {
    assert(request.nonce != 0, "nonce must not be zero");
    assert(request.audience != 0, "audience must not be zero");
    assert(leaf_index != 0, "leaf_index must not be zero");
    // The verifier checks a World ID ownership proof for this fresh commitment.
    assert(
        credential::compute_sub(leaf_index, holder_blinder) == holder_commitment,
        "wrong holder commitment",
    );
    verify(request, issuer, issuer_schema_id, leaf_index, signed, email, email_len, email_salt);
}
