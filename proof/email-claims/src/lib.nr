use world_id_components::{
    credential,
    types::{CredentialInputs, PublicKey},
    var_hash,
};

pub global EMAIL_MAX: u32 = 96;
pub global DOMAIN_MAX: u32 = 63;
pub global SCHEMA: Field = 65001;
pub global ISSUER_VERSION: Field = 1;
pub global POLICY_ID: Field = 1;
pub global CREDENTIAL_TTL_SECS: u64 = 86400;

/// Domain separator for the Poseidon2 t=16 issuance commitment (`b"EMAILISSUE1"`).
pub global DS_ISSUANCE_COMMITMENT: Field = 0x454d41494c495353554531;

pub struct Request {
    pub nonce: Field,
    pub audience: Field,
    pub now: Field,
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

/// Single comptime ASCII classification table shared across email and domain validation:
/// - `0`: invalid (`< 33` or `> 126`)
/// - `1`: printable ASCII outside lowercase domain characters
/// - `2`: valid lowercase domain character (`a-z`, `0-9`, `-`, `.`)
comptime fn email_char_class_table() -> [u8; 256] {
    let mut table = [0; 256];
    for b in 33..127 {
        table[b] = 1;
    }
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

/// Comptime table for raw JSON email canonicalization in issuance:
/// - `0`: invalid (`< 33`, `> 126`, or `\` so raw JSON strings need no unescaping)
/// - `1`: printable ASCII valid only in the local part
/// - `45..=122`: valid domain character mapped to lowercase ASCII (`A-Z` -> `a-z`, others unchanged)
pub comptime fn issuance_char_table() -> [u8; 256] {
    let mut table = [0; 256];
    for b in 33..127 {
        table[b] = 1;
    }
    table[92] = 0; // Reject '\\' in raw JSON strings.
    for b in 97..123 {
        table[b] = b as u8;
    }
    for b in 65..91 {
        table[b] = (b + 32) as u8;
    }
    for b in 48..58 {
        table[b] = b as u8;
    }
    table[45] = 45; // '-'
    table[46] = 46; // '.'
    table
}

pub fn verify(
    request: Request,
    issuer: PublicKey,
    leaf: Field,
    signed: CredentialInputs,
    email: [u8; EMAIL_MAX],
    email_len: u32,
    email_salt: [u8; 32],
    domain_salt: [u8; 32],
) {
    let claims = credential::verify(
        credential::CredentialPublic {
            cred_pk: issuer,
            issuer_schema_id: SCHEMA,
            issuer_version: ISSUER_VERSION,
            genesis_issued_at_min: 0,
        },
        request.now,
        leaf,
        signed,
    );
    assert(signed.associated_data_hash == 0, "unexpected associated data");
    claims[2].assert_max_bit_size::<64>();
    assert((claims[2] as u64) <= (request.now as u64), "verification time is in the future");
    assert(claims[3] == POLICY_ID, "wrong test policy");
    for i in 4..15 {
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
            assert(char_class[b as u32] != 0, "email must use printable ASCII");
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

    assert(
        claims[0] == email_commitment_with_mask(email, email_len, email_mask, email_salt),
        "wrong email commitment",
    );
    assert(
        claims[1] == domain_commitment_with_mask(request.domain, request.domain_len, domain_mask, domain_salt),
        "wrong domain commitment",
    );
}

pub fn email_commitment(email: [u8; EMAIL_MAX], len: u32, salt: [u8; 32]) -> Field {
    email_commitment_with_mask(email, len, prefix_mask::<EMAIL_MAX>(len), salt)
}

pub fn email_commitment_with_mask(
    email: [u8; EMAIL_MAX],
    len: u32,
    mask: [bool; EMAIL_MAX],
    salt: [u8; 32],
) -> Field {
    let tags = comptime { var_hash::safe_tags::<14, 97>("CLAIMS_HASH_V1".as_bytes(), 53) };
    salted_commitment::<17, EMAIL_MAX, 5, 97, 53>(
        "world-id/email/v1".as_bytes(),
        email,
        len,
        mask,
        salt,
        tags,
    )
}

pub fn domain_commitment(domain: [u8; DOMAIN_MAX], len: u32, salt: [u8; 32]) -> Field {
    domain_commitment_with_mask(domain, len, prefix_mask::<DOMAIN_MAX>(len), salt)
}

pub fn domain_commitment_with_mask(
    domain: [u8; DOMAIN_MAX],
    len: u32,
    mask: [bool; DOMAIN_MAX],
    salt: [u8; 32],
) -> Field {
    let tags = comptime { var_hash::safe_tags::<14, 64>("CLAIMS_HASH_V1".as_bytes(), 54) };
    salted_commitment::<18, DOMAIN_MAX, 4, 64, 54>(
        "world-id/domain/v1".as_bytes(),
        domain,
        len,
        mask,
        salt,
        tags,
    )
}

fn salted_commitment<let LABEL_LEN: u32, let MAX_LEN: u32, let CHUNKS: u32, let NUM_TAGS: u32, let PREFIX_LEN: u32>(
    label: [u8; LABEL_LEN],
    value: [u8; MAX_LEN],
    len: u32,
    mask: [bool; MAX_LEN],
    salt: [u8; 32],
    tags: [Field; NUM_TAGS],
) -> Field {
    let mut chunks: [Field; CHUNKS] = [0; CHUNKS];

    // Pack the fixed-length prefix (`label || salt[32] || u32_be(len)`) without conditionals.
    // Since `MAX_LEN < 256`, the upper three big-endian length bytes are always zero.
    for i in 0..LABEL_LEN {
        chunks[i / 31] = chunks[i / 31] * 256 + label[i] as Field;
    }
    for i in 0..32 {
        let pos = LABEL_LEN + i;
        chunks[pos / 31] = chunks[pos / 31] * 256 + salt[i] as Field;
    }
    for b in 0..3 {
        let pos = LABEL_LEN + 32 + b;
        chunks[pos / 31] = chunks[pos / 31] * 256;
    }
    let len_pos = LABEL_LEN + 35;
    chunks[len_pos / 31] = chunks[len_pos / 31] * 256 + len as Field;

    for i in 0..MAX_LEN {
        if mask[i] {
            let pos = PREFIX_LEN + i;
            chunks[pos / 31] = chunks[pos / 31] * 256 + value[i] as Field;
        }
    }

    var_hash::h_var::<CHUNKS, NUM_TAGS, PREFIX_LEN>(chunks, (PREFIX_LEN + len) as Field, tags)
}
