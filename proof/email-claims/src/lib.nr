use poseidon2::bn254::permutation;
use world_id_components::{
    credential,
    types::{CredentialInputs, PublicKey},
};

pub global EMAIL_MAX: u32 = 96;
pub global DOMAIN_MAX: u32 = 63;
pub global ISSUER_VERSION: Field = 1;
pub global POLICY_ID: Field = 1;
pub global CREDENTIAL_TTL_SECS: u64 = 31_536_000;

/// Domain separator for the Poseidon2 t=8 salted email commitment in `claims[0]` (`b"EMAILCOMMIT1"`).
pub global DS_EMAIL_COMMITMENT: Field = 0x454d41494c434f4d4d495431;

/// Domain separator for the Poseidon2 t=8 deterministic email digest (`b"EMAILDIGEST1"`).
pub global DS_EMAIL_DIGEST: Field = 0x454d41494c44494745535431;

pub struct Request {
    pub nonce: Field,
    pub audience: Field,
    pub now: Field,
    /// Verifier-chosen bound: the proof requires `genesis_issued_at_min <= genesis_issued_at`.
    pub genesis_issued_at_min: Field,
    pub domain_len: u32,
    pub domain: [u8; DOMAIN_MAX],
    pub disclose_email: bool,
    pub disclosed_email_len: u32,
    pub disclosed_email: [u8; EMAIL_MAX],
}

/// Returns `mask[i] == (i < len)` for `0 <= len <= N` without per-element range checks.
pub fn prefix_mask<let N: u32>(len: u32) -> [bool; N] {
    assert(len <= N, "length exceeds maximum");
    let mut mask = [false; N];
    let mut active = true;
    for i in 0..N {
        if i == len {
            active = false;
        }
        mask[i] = active;
    }
    mask
}

/// Comptime ASCII classification table for Policy v1 canonical emails and lowercase DNS domains:
/// - `0`: invalid (`< 33`, `> 126`, `\` = 92, `+` = 43, or uppercase `A-Z`)
/// - `1`: printable ASCII valid only in a canonical local part
/// - `2`: valid lowercase domain character (`a-z`, `0-9`, `-`, `.`)
pub comptime fn email_char_class_table() -> [u8; 256] {
    let mut table = [0; 256];
    for b in 33..127 {
        table[b] = 1;
    }
    for b in 65..91 {
        table[b] = 0; // Canonical emails must be lowercase ASCII.
    }
    table[43] = 0; // Canonical emails strip '+' subaddressing.
    table[92] = 0; // Reject '\\' in raw JSON strings.
    for b in 97..123 {
        table[b] = 2;
    }
    for b in 48..58 {
        table[b] = 2;
    }
    table[45] = 2; // '-'
    table[46] = 2; // '.'
    table
}

/// Comptime table mapping raw JSON email bytes to lowercase ASCII:
/// - `0`: invalid (`< 33`, `> 126`, or `\` so raw JSON strings need no unescaping)
/// - `33..=126`: valid printable ASCII with `A-Z` folded to `a-z`
pub comptime fn issuance_lower_table() -> [u8; 256] {
    let mut table = [0; 256];
    for b in 33..127 {
        table[b] = b as u8;
    }
    for b in 65..91 {
        table[b] = (b + 32) as u8;
    }
    table[92] = 0; // Reject '\\' in raw JSON strings.
    table
}

/// Packs a zero-padded canonical email into 4 BN254 field elements using little-endian 31-byte chunks.
pub fn pack_email_claims(email: [u8; EMAIL_MAX]) -> [Field; 4] {
    let mut claims: [Field; 4] = [0; 4];
    for k in 0..3 {
        let mut acc: Field = 0;
        let base = k * 31;
        for rev in 0..31 {
            let j = 30 - rev;
            acc = acc * 256 + email[base + j] as Field;
        }
        claims[k] = acc;
    }
    claims[3] = email[93] as Field + email[94] as Field * 256 + email[95] as Field * 65536;
    claims
}

/// Commits to a zero-padded canonical email: `Poseidon2_t8([DS, packed[0..4], salt, 0, 0])[1]`.
pub fn email_commitment(email: [u8; EMAIL_MAX], salt: Field) -> Field {
    let packed = pack_email_claims(email);
    permutation::t8([DS_EMAIL_COMMITMENT, packed[0], packed[1], packed[2], packed[3], salt, 0, 0])[1]
}

/// Deterministic, unsalted digest of a zero-padded canonical email:
/// `Poseidon2_t8([DS_EMAIL_DIGEST, packed[0..4], 0, 0, 0])[1]`.
///
/// Anyone can recompute it for a guessed address. The issuer keys uniqueness on a keyed hash of it.
pub fn email_digest(email: [u8; EMAIL_MAX]) -> Field {
    let packed = pack_email_claims(email);
    permutation::t8([DS_EMAIL_DIGEST, packed[0], packed[1], packed[2], packed[3], 0, 0, 0])[1]
}

pub fn verify(
    request: Request,
    issuer: PublicKey,
    issuer_schema_id: Field,
    leaf: Field,
    signed: CredentialInputs,
    email: [u8; EMAIL_MAX],
    email_len: u32,
    email_salt: Field,
) {
    assert(issuer_schema_id != 0, "schema must not be zero");
    let claims = credential::verify(
        credential::CredentialPublic {
            cred_pk: issuer,
            issuer_schema_id,
            genesis_issued_at_min: request.genesis_issued_at_min,
        },
        ISSUER_VERSION,
        request.now,
        leaf,
        signed,
    );
    assert(signed.associated_data_hash == 0, "unexpected associated data");
    claims[1].assert_max_bit_size::<64>();
    assert((claims[1] as u64) <= (request.now as u64), "verification time is in the future");
    assert(claims[2] == POLICY_ID, "wrong policy");
    for i in 3..15 {
        assert(claims[i] == 0, "unexpected claim");
    }

    assert(email_len <= EMAIL_MAX, "email is too long");
    assert(request.domain_len > 0, "domain is empty");
    assert(request.domain_len <= DOMAIN_MAX, "domain is too long");
    assert(email_len > request.domain_len + 1, "email has no local part");
    let local_len = email_len - request.domain_len - 1;

    let email_mask = prefix_mask::<EMAIL_MAX>(email_len);
    let domain_mask = prefix_mask::<DOMAIN_MAX>(request.domain_len);
    let char_class = comptime { email_char_class_table() };

    for i in 0..EMAIL_MAX {
        let b = email[i];
        if email_mask[i] {
            assert(char_class[b as u32] != 0, "email must use canonical printable ASCII");
            assert((b == 64) == (i == local_len), "email must have one separator");
        } else {
            assert(b == 0, "email padding must be zero");
        }
        let expected_disclosed = if request.disclose_email { b } else { 0 };
        assert(request.disclosed_email[i] == expected_disclosed, "wrong email disclosure");
    }
    assert(
        request.disclosed_email_len == if request.disclose_email { email_len } else { 0 },
        "wrong disclosure length",
    );

    // Validate lowercase DNS label syntax and match domain bytes against the email suffix.
    // Start with `prev_dot = true` to reject leading '.' or '-' with the same transition rule.
    let domain_start = (local_len + 1) as u8;
    let mut prev_dot = true;
    let mut prev_dash = false;
    for i in 0..DOMAIN_MAX {
        let b = request.domain[i];
        if domain_mask[i] {
            assert(char_class[b as u32] == 2, "domain must use lowercase ASCII");
            let is_dot = b == 46;
            let is_dash = b == 45;
            assert(!(prev_dot & (is_dot | is_dash)), "invalid domain label start");
            assert(!(prev_dash & is_dot), "invalid domain label end");
            assert(email[(domain_start + i as u8) as u32] == b, "wrong email domain");
            prev_dot = is_dot;
            prev_dash = is_dash;
        } else {
            assert(b == 0, "domain padding must be zero");
        }
    }
    assert(!prev_dot & !prev_dash, "invalid domain end");

    assert(claims[0] == email_commitment(email, email_salt), "wrong email commitment");
}
