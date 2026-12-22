use bignum::{params::BigNumParams, RuntimeBigNum};
use email_claims::{
    DOMAIN_MAX, EMAIL_MAX, email_char_class_table, email_commitment, email_digest,
    issuance_lower_table, prefix_mask,
};
use json_parser::{JSON1kbJwt, JSON256b};
use rsa::rsa::verify_sha256_pkcs1v15;

global MAX_HEADER_BYTES: u32 = 256;
global MAX_PAYLOAD_BYTES: u32 = 1024;
global MAX_HEADER_B64: u32 = 342;
global MAX_PAYLOAD_B64: u32 = 1366;
global MAX_JWT_MESSAGE: u32 = 1709; // 342 + 1 ('.') + 1366
global MAX_AUD_BYTES: u32 = 119; // Fits in 2 SHA-256 blocks (119 + 9 = 128); Google client IDs are ~72 bytes.
global BASE64URL_ALPHABET: [u8; 64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".as_bytes();
global SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
/// 23-byte label of the OIDC nonce preimage `label || work_commitment || school_commitment || secret`.
global NONCE_LABEL: [u8; 23] = "world-id/email-nonce/v1".as_bytes();

/// Proves facts about one Google ID token on the client without revealing the token, the email
/// address, or the email salt.
///
/// Public outputs: the Google RSA modulus, the audience hash, both slot commitments, the
/// token's `iat` and `exp`, the email domain, the normalized `hd`, the salted email commitment
/// `c` (credential `claims[0]`), the deterministic email digest, and a replay tag for the nonce.
fn main(
    modulus: pub [u8; 256],
    client_id_hash: pub [u8; 32],
    work_commitment: pub Field,
    school_commitment: pub Field,
    verified_at: pub u64,
    expires_at: pub u64,
    domain: pub [u8; DOMAIN_MAX],
    domain_len: pub u32,
    hd: pub [u8; DOMAIN_MAX],
    hd_len: pub u32,
    commitment: pub Field,
    digest: pub Field,
    replay_tag: pub Field,
    header: BoundedVec<u8, 256>,
    payload: BoundedVec<u8, 1024>,
    rsa_signature: [u8; 256],
    redc: [u128; 18],
    nonce_secret: [u8; 32],
    email_salt: Field,
) {
    // 1. Validate JWT header and RS256 signature over `base64url(header) || "." || base64url(payload)`.
    let header_len = header.len();
    let payload_len = payload.len();
    let header_mask = prefix_mask::<MAX_HEADER_BYTES>(header_len);
    let payload_mask = prefix_mask::<MAX_PAYLOAD_BYTES>(payload_len);

    let (header_clean, header_padded) =
        mask_and_pad_spaces::<MAX_HEADER_BYTES, 256>(header, header_mask);
    let (payload_clean, payload_padded) =
        mask_and_pad_spaces::<MAX_PAYLOAD_BYTES, 1024>(payload, payload_mask);

    let header_json = JSON256b::parse_json(header_padded);
    let alg_val = header_json.get_value_unchecked::<5, _>("alg".as_bytes());
    assert(alg_val.is_string(), "JWT alg must be a string");
    assert(alg_val.value() == BoundedVec::from_array("RS256".as_bytes()), "wrong JWT algorithm");

    let (encoded_header, header_b64_len) =
        base64url_encode::<MAX_HEADER_BYTES, MAX_HEADER_B64>(header_clean, header_len);
    let (encoded_payload, payload_b64_len) =
        base64url_encode::<MAX_PAYLOAD_BYTES, MAX_PAYLOAD_B64>(payload_clean, payload_len);

    // Safety: every byte in `0..message_len` is constrained below via read-only checks.
    let message = unsafe {
        concat_jwt_message(encoded_header, header_b64_len, encoded_payload, payload_b64_len)
    };
    let mut in_header = true;
    for i in 0..MAX_HEADER_B64 {
        let is_dot = i == header_b64_len;
        if is_dot {
            in_header = false;
            assert(message[i] == 46, "missing JWT dot separator");
        } else if in_header {
            assert(message[i] == encoded_header[i], "JWT header mismatch");
        }
    }
    if header_b64_len == MAX_HEADER_B64 {
        assert(message[MAX_HEADER_B64] == 46, "missing JWT dot separator");
    }
    let payload_b64_mask = prefix_mask::<MAX_PAYLOAD_B64>(payload_b64_len);
    let payload_offset_u16 = (header_b64_len + 1) as u16;
    for i in 0..MAX_PAYLOAD_B64 {
        if payload_b64_mask[i] {
            let idx = (payload_offset_u16 + i as u16) as u32;
            assert(message[idx] == encoded_payload[i], "JWT payload mismatch");
        }
    }
    let message_len = header_b64_len + 1 + payload_b64_len;

    assert(modulus[0] >= 128, "RSA key must have 2048 bits");
    let params: BigNumParams<18, 2048> = BigNumParams::new(false, rsa_limbs(modulus), redc);
    let signature = RuntimeBigNum::from_be_bytes(params, rsa_signature);
    let message_digest = sha256_var(message, message_len);
    assert(verify_sha256_pkcs1v15(message_digest, signature, 65537), "invalid Google signature");

    // 2. Verify Google OIDC token claims and World ID enrollment nonce binding.
    let json = JSON1kbJwt::parse_json(payload_padded);
    let iss_val = json.get_value_unchecked::<27, _>("iss".as_bytes());
    assert(iss_val.is_string(), "JWT iss must be a string");
    let iss = iss_val.value();
    assert(
        (iss == BoundedVec::from_array("https://accounts.google.com".as_bytes()))
            | (iss == BoundedVec::from_array("accounts.google.com".as_bytes())),
        "wrong token issuer",
    );

    let aud_val = json.get_value_unchecked::<MAX_AUD_BYTES, _>("aud".as_bytes());
    assert(aud_val.is_string(), "JWT aud must be a string");
    let aud = aud_val.value();
    assert(sha256_var(aud.storage(), aud.len()) == client_id_hash, "wrong token audience");
    if json.key_exists("azp".as_bytes()) {
        let azp_val = json.get_value_unchecked::<MAX_AUD_BYTES, _>("azp".as_bytes());
        assert(azp_val.is_string(), "JWT azp must be a string");
        assert(azp_val.value() == aud, "wrong authorized presenter");
    }

    // The issuer checks `verified_at <= now < expires_at` and the evidence age.
    assert(json.get_number_unchecked("iat".as_bytes()) == verified_at, "wrong iat");
    assert(json.get_number_unchecked("exp".as_bytes()) == expires_at, "wrong exp");
    assert(verified_at < expires_at, "expired token");
    if json.key_exists("nbf".as_bytes()) {
        assert(json.get_number_unchecked("nbf".as_bytes()) <= verified_at, "token is not valid yet");
    }

    json.assert_nonempty_string("sub".as_bytes());
    assert(json.get_literal_unchecked("email_verified".as_bytes()).to_bool(), "unverified email");

    // Zero denotes an absent slot. The issuer checks the selected opening outside this circuit.
    assert((work_commitment != 0) | (school_commitment != 0), "both slots absent");
    let nonce_val = json.get_value_unchecked::<43, _>("nonce".as_bytes());
    assert(nonce_val.is_string(), "JWT nonce must be a string");
    let nonce = nonce_val.value();
    assert(nonce.len() == 43, "wrong nonce");
    let nonce_digest = compute_nonce_digest(work_commitment, school_commitment, nonce_secret);
    let (expected_nonce, _) = base64url_encode::<32, 43>(nonce_digest, 32);
    let nonce_bytes = nonce.storage();
    for i in 0..43 {
        assert(nonce_bytes[i] == expected_nonce[i], "wrong nonce");
    }
    let mut tag: Field = 0;
    for i in 0..31 {
        tag = tag * 256 + nonce_digest[i] as Field;
    }
    assert(replay_tag == tag, "wrong replay tag");

    // 3. Canonicalize email (Policy v1) and require a non-consumer Google Workspace `hd` claim.
    let email_val = json.get_value_unchecked::<EMAIL_MAX, _>("email".as_bytes());
    assert(email_val.is_string(), "JWT email must be a string");
    let email_raw = email_val.value();
    let email_len = email_raw.len();
    let email_mask = prefix_mask::<EMAIL_MAX>(email_len);

    // Safety: `separator` is constrained by `(b == 64) == (i == separator)`, and `plus_pos` is
    // constrained to be either the first '+' before `separator` or `separator` itself.
    let (separator, plus_pos) = unsafe { find_email_markers(email_raw.storage(), email_len) };
    assert((separator > 0) & (separator + 1 < email_len), "invalid email separator");
    assert((plus_pos > 0) & (plus_pos <= separator), "invalid subaddress marker");
    let domain_len_raw = email_len - separator - 1;
    assert((domain_len_raw > 0) & (domain_len_raw <= DOMAIN_MAX), "invalid email domain length");

    let lower_table = comptime { issuance_lower_table() };
    let char_class = comptime { email_char_class_table() };
    let raw_bytes = email_raw.storage();
    let mut lowered_raw: [u8; EMAIL_MAX] = [0; EMAIL_MAX];
    let mut before_plus = true;
    let mut in_domain = false;
    let mut prev_dot = true;
    let mut prev_dash = false;
    for i in 0..EMAIL_MAX {
        if i == plus_pos {
            before_plus = false;
        }
        if email_mask[i] {
            let b = raw_bytes[i];
            let lowered = lower_table[b as u32];
            assert(lowered != 0, "email must use printable ASCII");
            let is_sep = i == separator;
            assert((b == 64) == is_sep, "invalid email separator");
            if before_plus {
                assert(b != 43, "plus_pos must be first subaddress marker");
            }
            if (i == plus_pos) & (plus_pos < separator) {
                assert(b == 43, "missing subaddress marker");
            }
            if in_domain {
                assert(char_class[lowered as u32] == 2, "invalid domain");
                let is_dot = lowered == 46;
                let is_dash = lowered == 45;
                assert(!(prev_dot & (is_dot | is_dash)), "invalid domain label start");
                assert(!(prev_dash & is_dot), "invalid domain label end");
                prev_dot = is_dot;
                prev_dash = is_dash;
            }
            lowered_raw[i] = lowered;
            if is_sep {
                in_domain = true;
            }
        }
    }
    assert(!prev_dot & !prev_dash, "invalid domain end");

    // Safety: every byte of `canon` in `0..EMAIL_MAX` is uniquely constrained below.
    let canon = unsafe { build_canonical_email(lowered_raw, plus_pos, separator, domain_len_raw) };
    let local_mask = prefix_mask::<EMAIL_MAX>(plus_pos);
    for i in 0..EMAIL_MAX {
        if local_mask[i] {
            assert(canon[i] == lowered_raw[i], "canonical local mismatch");
        }
    }
    assert(canon[plus_pos] == 64, "canonical separator mismatch");

    let domain_mask = prefix_mask::<DOMAIN_MAX>(domain_len_raw);
    let raw_domain_start = (separator + 1) as u8;
    let canon_domain_start = (plus_pos + 1) as u8;
    assert(domain_len == domain_len_raw, "wrong public domain length");
    for i in 0..DOMAIN_MAX {
        if domain_mask[i] {
            let d = lowered_raw[(raw_domain_start + i as u8) as u32];
            assert(canon[(canon_domain_start + i as u8) as u32] == d, "canonical domain mismatch");
            assert(domain[i] == d, "wrong public domain");
        } else {
            assert(domain[i] == 0, "public domain padding must be zero");
        }
    }

    let canon_len = plus_pos + 1 + domain_len_raw;
    let canon_mask = prefix_mask::<EMAIL_MAX>(canon_len);
    for i in 0..EMAIL_MAX {
        if !canon_mask[i] {
            assert(canon[i] == 0, "canonical padding must be zero");
        }
    }

    // Normalize the signed Workspace `hd` claim separately: lowercase ASCII DNS name.
    let hd_val = json.get_value_unchecked::<DOMAIN_MAX, _>("hd".as_bytes());
    assert(hd_val.is_string(), "JWT hd must be a string");
    let hd_raw = hd_val.value();
    assert(hd_raw.len() > 0, "empty hd");
    assert(hd_len == hd_raw.len(), "wrong public hd length");
    let hd_mask = prefix_mask::<DOMAIN_MAX>(hd_raw.len());
    let hd_bytes = hd_raw.storage();
    let mut hd_prev_dot = true;
    let mut hd_prev_dash = false;
    for i in 0..DOMAIN_MAX {
        if hd_mask[i] {
            let lowered = lower_table[hd_bytes[i] as u32];
            assert(char_class[lowered as u32] == 2, "invalid hd");
            let is_dot = lowered == 46;
            let is_dash = lowered == 45;
            assert(!(hd_prev_dot & (is_dot | is_dash)), "invalid hd label start");
            assert(!(hd_prev_dash & is_dot), "invalid hd label end");
            hd_prev_dot = is_dot;
            hd_prev_dash = is_dash;
            assert(hd[i] == lowered, "wrong public hd");
        } else {
            assert(hd[i] == 0, "public hd padding must be zero");
        }
    }
    assert(!hd_prev_dot & !hd_prev_dash, "invalid hd end");

    let mut is_gmail = domain_len == 9;
    let gmail_bytes = "gmail.com".as_bytes();
    for i in 0..9 {
        is_gmail = is_gmail & (domain[i] == gmail_bytes[i]);
    }
    assert(!is_gmail, "consumer gmail domains are not supported");
    let mut is_googlemail = domain_len == 14;
    let googlemail_bytes = "googlemail.com".as_bytes();
    for i in 0..14 {
        is_googlemail = is_googlemail & (domain[i] == googlemail_bytes[i]);
    }
    assert(!is_googlemail, "consumer gmail domains are not supported");

    // 4. Commit to the canonical email: salted commitment `c` for `claims[0]`, and the
    // deterministic digest the issuer keys uniqueness on.
    assert(email_salt != 0, "email salt must not be zero");
    assert(commitment == email_commitment(canon, email_salt), "wrong email commitment");
    assert(digest == email_digest(canon), "wrong email digest");
}

fn compute_nonce_digest(work_commitment: Field, school_commitment: Field, secret: [u8; 32]) -> [u8; 32] {
    let mut nonce_input: [u8; 119] = [0; 119];
    for i in 0..23 {
        nonce_input[i] = NONCE_LABEL[i];
    }
    let work_bytes: [u8; 32] = work_commitment.to_be_bytes();
    let school_bytes: [u8; 32] = school_commitment.to_be_bytes();
    for i in 0..32 {
        nonce_input[23 + i] = work_bytes[i];
        nonce_input[55 + i] = school_bytes[i];
        nonce_input[87 + i] = secret[i];
    }
    sha256_119(nonce_input)
}

fn mask_and_pad_spaces<let N: u32, let M: u32>(
    value: BoundedVec<u8, N>,
    mask: [bool; N],
) -> ([u8; N], [u8; M]) {
    let raw = value.storage();
    let mut zeroed: [u8; N] = [0; N];
    let mut padded: [u8; M] = [32; M];
    for i in 0..N {
        if mask[i] {
            let b = raw[i];
            zeroed[i] = b;
            padded[i] = b;
        }
    }
    (zeroed, padded)
}

fn rsa_limbs(bytes: [u8; 256]) -> [u128; 18] {
    let mut result = [0; 18];
    for i in 0..256 {
        result[i / 15] += (bytes[255 - i] as u128) << (((i % 15) * 8) as u128);
    }
    result
}

unconstrained fn split_byte_6_2(b: u8) -> (u8, Field) {
    (b >> 2, (b & 3) as Field)
}

unconstrained fn split_byte_4_4(b: u8) -> (u8, Field) {
    (b >> 4, (b & 15) as Field)
}

unconstrained fn split_byte_2_6(b: u8) -> (u8, u8) {
    (b >> 6, b & 63)
}

/// Base64url-encodes `bytes[0..len]` (requiring `bytes[i] == 0` past `len`) using
/// minimal byte-split constraints and static indexing (zero `AND` blackbox calls, zero RAM).
///
/// Soundness note: for any `b: u8` and `hi: u8`, `0 <= hi * K + lo <= 255 * K + (K - 1) << p`,
/// so constraining `lo < K` and `b == hi * K + lo` uniquely forces `hi == b / K < 256 / K`
/// without redundant range checks on `hi`.
fn base64url_encode<let N: u32, let M: u32>(bytes: [u8; N], len: u32) -> ([u8; M], u32) {
    assert(len <= N, "base64url input too long");
    let mut out: [u8; M] = [0; M];
    let full_groups = N / 3;
    for g in 0..full_groups {
        let i0 = g * 3;
        let b0 = bytes[i0];
        let b1 = bytes[i0 + 1];
        let b2 = bytes[i0 + 2];

        // Safety: `r0 < 4` and `b0 == 4 * s0 + r0` with `s0: u8` uniquely constrain `(s0, r0)`.
        let (s0, r0) = unsafe { split_byte_6_2(b0) };
        // Safety: `lo1 < 16` and `b1 == 16 * hi1 + lo1` with `hi1: u8` uniquely constrain `(hi1, lo1)`.
        let (hi1, lo1) = unsafe { split_byte_4_4(b1) };
        // Safety: `s3 < 64` and `b2 == 64 * hi2 + s3` with `hi2: u8` uniquely constrain `(hi2, s3)`.
        let (hi2, s3) = unsafe { split_byte_2_6(b2) };
        r0.assert_max_bit_size::<2>();
        lo1.assert_max_bit_size::<4>();
        (s3 as Field).assert_max_bit_size::<6>();

        assert(b0 as Field == s0 as Field * 4 + r0);
        assert(b1 as Field == hi1 as Field * 16 + lo1);
        assert(b2 as Field == hi2 as Field * 64 + s3 as Field);

        let s1_f = r0 * 16 + hi1 as Field;
        let s2_f = lo1 * 4 + hi2 as Field;
        s1_f.assert_max_bit_size::<8>();
        s2_f.assert_max_bit_size::<8>();
        let s1 = s1_f as u8;
        let s2 = s2_f as u8;

        let o0 = g * 4;
        out[o0] = BASE64URL_ALPHABET[s0 as u32];
        out[o0 + 1] = BASE64URL_ALPHABET[s1 as u32];
        out[o0 + 2] = BASE64URL_ALPHABET[s2 as u32];
        out[o0 + 3] = BASE64URL_ALPHABET[s3 as u32];
    }

    let rem = N % 3;
    let i0 = full_groups * 3;
    let o0 = full_groups * 4;
    if rem == 1 {
        let b0 = bytes[i0];
        // Safety: `r0 < 4` and `b0 == 4 * s0 + r0` with `s0: u8` uniquely constrain `(s0, r0)`.
        let (s0, r0) = unsafe { split_byte_6_2(b0) };
        r0.assert_max_bit_size::<2>();
        assert(b0 as Field == s0 as Field * 4 + r0);
        let s1_f = r0 * 16;
        s1_f.assert_max_bit_size::<8>();
        out[o0] = BASE64URL_ALPHABET[s0 as u32];
        out[o0 + 1] = BASE64URL_ALPHABET[(s1_f as u8) as u32];
    } else if rem == 2 {
        let b0 = bytes[i0];
        let b1 = bytes[i0 + 1];
        // Safety: `r0 < 4` and `b0 == 4 * s0 + r0` with `s0: u8` uniquely constrain `(s0, r0)`.
        let (s0, r0) = unsafe { split_byte_6_2(b0) };
        // Safety: `lo1 < 16` and `b1 == 16 * hi1 + lo1` with `hi1: u8` uniquely constrain `(hi1, lo1)`.
        let (hi1, lo1) = unsafe { split_byte_4_4(b1) };
        r0.assert_max_bit_size::<2>();
        lo1.assert_max_bit_size::<4>();
        assert(b0 as Field == s0 as Field * 4 + r0);
        assert(b1 as Field == hi1 as Field * 16 + lo1);
        let s1_f = r0 * 16 + hi1 as Field;
        let s2_f = lo1 * 4;
        s1_f.assert_max_bit_size::<8>();
        s2_f.assert_max_bit_size::<8>();
        out[o0] = BASE64URL_ALPHABET[s0 as u32];
        out[o0 + 1] = BASE64URL_ALPHABET[(s1_f as u8) as u32];
        out[o0 + 2] = BASE64URL_ALPHABET[(s2_f as u8) as u32];
    }

    (out, (len * 4 + 2) / 3)
}

unconstrained fn concat_jwt_message(
    header: [u8; MAX_HEADER_B64],
    header_len: u32,
    payload: [u8; MAX_PAYLOAD_B64],
    payload_len: u32,
) -> [u8; MAX_JWT_MESSAGE] {
    let mut msg: [u8; MAX_JWT_MESSAGE] = [0; MAX_JWT_MESSAGE];
    for i in 0..MAX_HEADER_B64 {
        if i < header_len {
            msg[i] = header[i];
        }
    }
    msg[header_len] = 46;
    let offset = header_len + 1;
    for i in 0..MAX_PAYLOAD_B64 {
        if i < payload_len {
            msg[offset + i] = payload[i];
        }
    }
    msg
}

unconstrained fn find_email_markers(bytes: [u8; EMAIL_MAX], len: u32) -> (u32, u32) {
    let mut separator = 0;
    for i in 0..EMAIL_MAX {
        if (i < len) & (bytes[i] == 64) {
            separator = i;
        }
    }
    let mut plus_pos = separator;
    let mut found_plus = false;
    for i in 0..EMAIL_MAX {
        if !found_plus & (i < separator) & (bytes[i] == 43) {
            plus_pos = i;
            found_plus = true;
        }
    }
    (separator, plus_pos)
}

unconstrained fn build_canonical_email(
    lowered: [u8; EMAIL_MAX],
    plus_pos: u32,
    separator: u32,
    domain_len: u32,
) -> [u8; EMAIL_MAX] {
    let mut out: [u8; EMAIL_MAX] = [0; EMAIL_MAX];
    for i in 0..EMAIL_MAX {
        if i < plus_pos {
            out[i] = lowered[i];
        }
    }
    out[plus_pos] = 64;
    for i in 0..DOMAIN_MAX {
        if i < domain_len {
            out[plus_pos + 1 + i] = lowered[separator + 1 + i];
        }
    }
    out
}

fn sha256_119(message: [u8; 119]) -> [u8; 32] {
    let mut w0: [u32; 16] = [0; 16];
    for w in 0..16 {
        let base = w * 4;
        w0[w] = pack_u32(message[base], message[base + 1], message[base + 2], message[base + 3]);
    }
    let state = std::hash::sha256_compression(w0, SHA256_IV);

    let mut w1: [u32; 16] = [0; 16];
    for w in 0..13 {
        let base = 64 + w * 4;
        w1[w] = pack_u32(message[base], message[base + 1], message[base + 2], message[base + 3]);
    }
    w1[13] = pack_u32(message[116], message[117], message[118], 128);
    w1[15] = 952; // 119 * 8 bits
    let state = std::hash::sha256_compression(w1, state);
    sha256_state_to_bytes(state)
}

/// Variable-length SHA-256 for `len <= N` (requires `N < 2^29` so `len * 8` fits in `u32`).
fn sha256_var<let N: u32>(message: [u8; N], len: u32) -> [u8; 32] {
    assert(len <= N, "invalid SHA-256 length");
    let blocks = (len + 9 + 63) / 64;
    let bit_len = len * 8;
    let mut state = SHA256_IV;
    let mut active_block = true;
    let mut in_msg = true;

    for block in 0..(N + 9 + 63) / 64 {
        if block == blocks {
            active_block = false;
        }
        let is_last = block + 1 == blocks;
        let mut words: [u32; 16] = [0; 16];
        for w in 0..16 {
            let base = block * 64 + w * 4;
            let mut word: Field = 0;
            for k in 0..4 {
                let idx = base + k;
                let byte: Field = if idx < N {
                    if idx == len {
                        in_msg = false;
                        128
                    } else if in_msg {
                        message[idx] as Field
                    } else {
                        0
                    }
                } else if idx == N {
                    if len == N { 128 } else { 0 }
                } else {
                    0
                };
                word = word * 256 + byte;
            }
            word.assert_max_bit_size::<32>();
            let word_u32 = word as u32;
            if w == 14 {
                words[w] = if is_last { 0 } else { word_u32 };
            } else if w == 15 {
                words[w] = if is_last { bit_len } else { word_u32 };
            } else {
                words[w] = word_u32;
            }
        }
        let next = std::hash::sha256_compression(words, state);
        if active_block {
            state = next;
        }
    }
    sha256_state_to_bytes(state)
}

fn pack_u32(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    let packed: Field = b0 as Field * 0x1000000
        + b1 as Field * 0x10000
        + b2 as Field * 0x100
        + b3 as Field;
    packed.assert_max_bit_size::<32>();
    packed as u32
}

fn sha256_state_to_bytes(state: [u32; 8]) -> [u8; 32] {
    let mut digest: [u8; 32] = [0; 32];
    for w in 0..8 {
        let bytes: [u8; 4] = (state[w] as Field).to_be_bytes();
        for k in 0..4 {
            digest[w * 4 + k] = bytes[k];
        }
    }
    digest
}
