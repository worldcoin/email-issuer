use email_claims::{EMAIL_MAX, Request, verify};
use poseidon2::bn254::permutation;
use world_id_components::{
    authentication,
    types::{AccountInputs, CredentialInputs, PublicKey},
};

/// Domain separator for the fixture presentation circuit's authenticator challenge (`b"CARM"`).
global DS_CREDENTIAL_AUTH: Field = 1128354381;

fn main(
    request: pub Request,
    issuer: pub PublicKey,
    issuer_schema_id: pub Field,
    account_root: pub Field,
    account: AccountInputs,
    signed: CredentialInputs,
    email: [u8; EMAIL_MAX],
    email_len: u32,
    email_salt: Field,
) {
    assert(request.nonce != 0, "nonce must not be zero");
    assert(request.audience != 0, "audience must not be zero");
    let message =
        permutation::t4([DS_CREDENTIAL_AUTH, request.nonce, request.audience, request.now])[1];
    let leaf = authentication::verify(account_root, message, account);
    verify(request, issuer, issuer_schema_id, leaf, signed, email, email_len, email_salt);
}
