use world_id_primitives::FieldElement;

pub const EMAIL_MAX_LEN: usize = 96;
pub const DOMAIN_MAX_LEN: usize = 63;
pub const EMAIL_CLAIM_CHUNKS: usize = 4;
const BYTES_PER_CHUNK: usize = 31;

/// Returns whether `domain` is a consumer Gmail domain excluded by Policy v1.
pub fn is_consumer_gmail_domain(domain: &str) -> bool {
    matches!(domain, "gmail.com" | "googlemail.com")
}

/// Returns whether `domain` is a valid lowercase ASCII DNS name within circuit bounds.
pub fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= DOMAIN_MAX_LEN
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn split_email(email: &str) -> Result<(&str, &str), String> {
    let (local, domain) = email.split_once('@').ok_or("Missing domain")?;
    if local.is_empty() || domain.contains('@') {
        return Err("Email must contain a single @ separator".into());
    }
    Ok((local, domain))
}

/// Validates a raw email address and applies Canonicalization Policy v1:
/// printable ASCII `0x21..=0x7E` excluding `\`, total raw length <= 96 bytes, single `@`,
/// ASCII-lowercased local part and domain, `+` subaddress suffix stripped from the first `+`
/// through `@` (rejecting an empty local part before `+`), dots preserved.
///
/// Returns `(canonical_email, lowercase_domain)`.
pub fn canonicalize_email(email: &str) -> Result<(String, String), String> {
    if email.len() > EMAIL_MAX_LEN || !email.bytes().all(|b| (33..=126).contains(&b) && b != b'\\')
    {
        return Err(
            "Email must use printable ASCII (excluding backslash) within length limits".into(),
        );
    }
    let (raw_local, raw_domain) = split_email(email)?;
    let stripped_local = raw_local
        .split_once('+')
        .map_or(raw_local, |(prefix, _)| prefix);
    if stripped_local.is_empty() {
        return Err("Email local part before + must not be empty".into());
    }
    let domain = raw_domain.to_ascii_lowercase();
    if !is_valid_domain(&domain) {
        return Err("Invalid email domain".into());
    }
    Ok((
        format!("{}@{domain}", stripped_local.to_ascii_lowercase()),
        domain,
    ))
}

/// Validates that `email` is already in Policy v1 canonical form and returns its domain slice.
pub fn validate_canonical_email(email: &str) -> Result<&str, String> {
    if email.len() > EMAIL_MAX_LEN
        || !email
            .bytes()
            .all(|b| (33..=126).contains(&b) && b != b'\\' && b != b'+' && !b.is_ascii_uppercase())
    {
        return Err(
            "Email must be canonical lowercase printable ASCII within length limits".into(),
        );
    }
    let (_, domain) = split_email(email)?;
    if !is_valid_domain(domain) {
        return Err("Invalid email domain".into());
    }
    Ok(domain)
}

/// Packs a canonical email address into 4 BN254 field elements using little-endian 31-byte chunks
/// (`claims[k] = sum_{j=0..30} email[31*k + j] * 256^j`, zero-padded past `email.len()`).
pub fn pack_email_claims(email: &str) -> Result<[FieldElement; EMAIL_CLAIM_CHUNKS], String> {
    validate_canonical_email(email)?;
    Ok(pack_canonical_email_bytes(email.as_bytes()))
}

pub(crate) fn pack_canonical_email_bytes(email: &[u8]) -> [FieldElement; EMAIL_CLAIM_CHUNKS] {
    let mut padded = [0_u8; EMAIL_MAX_LEN];
    padded[..email.len()].copy_from_slice(email);
    std::array::from_fn(|chunk_idx| {
        let start = chunk_idx * BYTES_PER_CHUNK;
        let end = (start + BYTES_PER_CHUNK).min(EMAIL_MAX_LEN);
        let mut be = [0_u8; 32];
        for (j, &byte) in padded[start..end].iter().enumerate() {
            be[31 - j] = byte;
        }
        FieldElement::from_be_bytes(&be).expect("31-byte chunk fits in BN254 scalar field")
    })
}

/// Unpacks 4 little-endian 31-byte email claim elements and validates the canonical email string.
pub fn unpack_email_claims(claims: &[FieldElement]) -> Result<String, String> {
    if claims.len() < EMAIL_CLAIM_CHUNKS {
        return Err("Expected at least 4 email claim elements".into());
    }
    let mut bytes = [0_u8; EMAIL_MAX_LEN];
    for (chunk_idx, claim) in claims[..EMAIL_CLAIM_CHUNKS].iter().enumerate() {
        let be = claim.to_be_bytes();
        let start = chunk_idx * BYTES_PER_CHUNK;
        let width = (EMAIL_MAX_LEN - start).min(BYTES_PER_CHUNK);
        if be[..32 - width].iter().any(|&b| b != 0) {
            return Err("Email claim chunk has non-zero high padding bytes".into());
        }
        for j in 0..width {
            bytes[start + j] = be[31 - j];
        }
    }
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(EMAIL_MAX_LEN);
    if bytes[len..].iter().any(|&b| b != 0) {
        return Err("Email claim contains non-zero byte after null terminator".into());
    }
    let email = std::str::from_utf8(&bytes[..len])
        .map_err(|_| "Email claim is not valid UTF-8")?
        .to_owned();
    validate_canonical_email(&email)?;
    Ok(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_applies_policy_v1() {
        let (email, domain) = canonicalize_email("Alice.Smith+Work+2@Sub.Example.COM").unwrap();
        assert_eq!(email, "alice.smith@sub.example.com");
        assert_eq!(domain, "sub.example.com");
        assert_eq!(validate_canonical_email(&email).unwrap(), "sub.example.com");

        let (stripped_empty_tag, _) = canonicalize_email("Alice+@Acme.COM").unwrap();
        assert_eq!(stripped_empty_tag, "alice@acme.com");
    }

    #[test]
    fn canonicalize_rejects_empty_local_before_plus_and_backslash() {
        assert!(canonicalize_email("+tag@acme.com").is_err());
        assert!(canonicalize_email("alice\\bob@acme.com").is_err());
    }

    #[test]
    fn canonical_validation_rejects_malformed_and_non_canonical_emails() {
        for invalid in [
            "",
            "missing-at.example",
            "@acme.com",
            "alice@",
            "two@@acme.com",
            "a@b@acme.com",
            "Alice@acme.com",
            "alice+tag@acme.com",
            "alice\\x@acme.com",
            "alice@UPPER.com",
            "alice @acme.com",
            "alice@.acme.com",
            "alice@acme.com.",
            "alice@sub..acme.com",
            "alice@-bad.com",
            "alice@bad-.com",
            &format!("{}@acme.com", "a".repeat(88)),
            &format!("a@{}.com", "b".repeat(60)),
        ] {
            assert!(
                validate_canonical_email(invalid).is_err(),
                "expected invalid canonical email: {invalid}"
            );
        }
    }

    #[test]
    fn pack_and_unpack_round_trip_including_max_length() {
        for sample in [
            "a@b.c",
            "alice.smith@research.example",
            &format!("{}@acme.example", "a".repeat(83)), // exact 96 bytes (fills chunk 3!)
        ] {
            let packed = pack_email_claims(sample).unwrap();
            assert_eq!(unpack_email_claims(&packed).unwrap(), sample);
        }
        // Verify little-endian encoding of "a@b.c".
        let packed = pack_email_claims("a@b.c").unwrap();
        let expected = u64::from(b'a')
            + (u64::from(b'@') << 8)
            + (u64::from(b'b') << 16)
            + (u64::from(b'.') << 24)
            + (u64::from(b'c') << 32);
        assert_eq!(packed[0], FieldElement::from(expected));
        assert_eq!(packed[1], FieldElement::ZERO);
        assert_eq!(packed[2], FieldElement::ZERO);
        assert_eq!(packed[3], FieldElement::ZERO);
    }

    #[test]
    fn unpack_rejects_high_padding_and_embedded_null() {
        let mut packed = pack_email_claims("a@b.c").unwrap();
        packed[3] = FieldElement::from(1_u64 << 24); // byte index 96 (out of 96-byte bound)
        assert!(unpack_email_claims(&packed).is_err());

        let mut embedded = pack_email_claims("a@b.c").unwrap();
        embedded[1] = FieldElement::from(u64::from(b'x'));
        assert!(unpack_email_claims(&embedded).is_err());
    }
}
