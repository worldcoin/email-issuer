use world_id_primitives::{poseidon, DomainSeparator, FieldElement};

pub const EMAIL_MAX_LEN: usize = 96;
pub const DOMAIN_MAX_LEN: usize = 63;
const EMAIL_CHUNKS: usize = 4;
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

/// Domain separator for the Poseidon2 t=8 salted email commitment in `claims[0]` (`b"EMAILCOMMIT1"`).
pub(crate) const DS_EMAIL_COMMITMENT: DomainSeparator<5> = DomainSeparator::new(b"EMAILCOMMIT1");

/// Commits to a canonical email address with a non-zero salt:
/// `Poseidon2(DS_EMAIL_COMMITMENT, [packed[0], packed[1], packed[2], packed[3], salt])`.
pub fn email_commitment(email: &str, salt: FieldElement) -> Result<FieldElement, String> {
    validate_canonical_email(email)?;
    if salt == FieldElement::ZERO {
        return Err("Email salt must not be zero".into());
    }
    let [c0, c1, c2, c3] = pack_canonical_email_bytes(email.as_bytes());
    Ok(poseidon::hash(DS_EMAIL_COMMITMENT, [c0, c1, c2, c3, salt]))
}

/// Domain separator for the Poseidon2 t=8 deterministic email digest (`b"EMAILDIGEST1"`).
pub(crate) const DS_EMAIL_DIGEST: DomainSeparator<4> = DomainSeparator::new(b"EMAILDIGEST1");

/// Deterministic, unsalted digest of a canonical email address:
/// `Poseidon2(DS_EMAIL_DIGEST, [packed[0], packed[1], packed[2], packed[3]])`.
///
/// Anyone who guesses the address can recompute it. The issuer keys uniqueness on it.
pub fn email_digest(email: &str) -> Result<FieldElement, String> {
    validate_canonical_email(email)?;
    Ok(poseidon::hash(
        DS_EMAIL_DIGEST,
        pack_canonical_email_bytes(email.as_bytes()),
    ))
}

/// Packs canonical email bytes into 4 BN254 field elements using little-endian 31-byte chunks
/// (`packed[k] = sum_{j=0..30} email[31*k + j] * 256^j`, zero-padded past `email.len()`).
fn pack_canonical_email_bytes(email: &[u8]) -> [FieldElement; EMAIL_CHUNKS] {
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
    fn packs_little_endian_chunks_including_max_length() {
        let packed = pack_canonical_email_bytes(b"a@b.c");
        let expected = u64::from(b'a')
            + (u64::from(b'@') << 8)
            + (u64::from(b'b') << 16)
            + (u64::from(b'.') << 24)
            + (u64::from(b'c') << 32);
        assert_eq!(packed[0], FieldElement::from(expected));
        assert_eq!(packed[1..], [FieldElement::ZERO; 3]);

        // A 96-byte email fills three bytes of the last chunk.
        let max = format!("{}@acme.example", "a".repeat(83));
        let packed = pack_canonical_email_bytes(max.as_bytes());
        let tail = u64::from(b'p') + (u64::from(b'l') << 8) + (u64::from(b'e') << 16);
        assert_eq!(packed[3], FieldElement::from(tail));
    }

    #[test]
    fn email_commitment_binds_email_and_salt() {
        let salt = FieldElement::from(7_u64);
        let base = email_commitment("alice@acme.example", salt).unwrap();
        assert_eq!(base, email_commitment("alice@acme.example", salt).unwrap());
        assert_ne!(base, email_commitment("bob@acme.example", salt).unwrap());
        assert_ne!(
            base,
            email_commitment("alice@acme.example", FieldElement::from(8_u64)).unwrap()
        );
        assert!(email_commitment("alice@acme.example", FieldElement::ZERO).is_err());
        assert!(email_commitment("Alice@acme.example", salt).is_err());
    }

    #[test]
    fn email_digest_is_deterministic_per_canonical_address() {
        let digest = email_digest("alice@acme.example").unwrap();
        assert_eq!(digest, email_digest("alice@acme.example").unwrap());
        assert_ne!(digest, email_digest("bob@acme.example").unwrap());
        assert!(email_digest("Alice@acme.example").is_err());
    }
}
