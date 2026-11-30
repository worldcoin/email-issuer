pub const EMAIL_MAX_LEN: usize = 96;
pub const DOMAIN_MAX_LEN: usize = 63;

pub const EMAIL_CLAIM_DOMAIN: &[u8] = b"world-id/email/v1";
pub const DOMAIN_CLAIM_DOMAIN: &[u8] = b"world-id/domain/v1";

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

/// Validates an email address and normalizes it by preserving the local part and lowercasing the domain.
///
/// Returns `(canonical_email, lowercase_domain)`.
pub fn canonicalize_email(email: &str) -> Result<(String, String), String> {
    if email.len() > EMAIL_MAX_LEN || !email.bytes().all(|b| (33..=126).contains(&b)) {
        return Err("Email must use printable ASCII within length limits".into());
    }
    let (local, raw_domain) = email.split_once('@').ok_or("Missing domain")?;
    if local.is_empty() || raw_domain.contains('@') {
        return Err("Email must contain a single @ separator".into());
    }
    let domain = raw_domain.to_ascii_lowercase();
    if !is_valid_domain(&domain) {
        return Err("Invalid email domain".into());
    }
    Ok((format!("{local}@{domain}"), domain))
}

/// Validates that `email` is already in canonical form and returns its domain slice.
pub fn validate_canonical_email(email: &str) -> Result<&str, String> {
    if email.len() > EMAIL_MAX_LEN || !email.bytes().all(|b| (33..=126).contains(&b)) {
        return Err("Email must use printable ASCII within length limits".into());
    }
    let (local, domain) = email.split_once('@').ok_or("Missing domain")?;
    if local.is_empty() || domain.contains('@') {
        return Err("Email must contain a single @ separator".into());
    }
    if !is_valid_domain(domain) {
        return Err("Invalid email domain".into());
    }
    Ok(domain)
}

/// Encodes a domain-separated, salted, length-prefixed claim byte string matching `email_claims`.
pub fn claim_bytes(label: &[u8], value: &str, salt: &[u8; 32]) -> Vec<u8> {
    let len = u32::try_from(value.len()).expect("claim length fits u32");
    let mut bytes = Vec::with_capacity(label.len() + salt.len() + 4 + value.len());
    bytes.extend_from_slice(label);
    bytes.extend_from_slice(salt);
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(value.as_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_preserves_local_part_and_lowercases_domain() {
        let (email, domain) = canonicalize_email("Owner+Tag@Sub.Example.COM").unwrap();
        assert_eq!(email, "Owner+Tag@sub.example.com");
        assert_eq!(domain, "sub.example.com");
        assert_eq!(validate_canonical_email(&email).unwrap(), "sub.example.com");
    }

    #[test]
    fn canonical_validation_rejects_malformed_and_uppercase_domains() {
        for invalid in [
            "",
            "missing-at.example",
            "@gmail.com",
            "alice@",
            "two@@gmail.com",
            "a@b@gmail.com",
            "alice@UPPER.com",
            "alice @gmail.com",
            "alice@.gmail.com",
            "alice@gmail.com.",
            "alice@sub..gmail.com",
            "alice@-bad.com",
            "alice@bad-.com",
            &format!("{}@gmail.com", "a".repeat(87)),
            &format!("a@{}.com", "b".repeat(60)),
        ] {
            assert!(
                validate_canonical_email(invalid).is_err(),
                "expected invalid canonical email: {invalid}"
            );
        }
    }

    #[test]
    fn claim_bytes_encodes_label_salt_big_endian_len_and_value() {
        let salt = [0xab; 32];
        let encoded = claim_bytes(EMAIL_CLAIM_DOMAIN, "a@b.c", &salt);
        assert_eq!(&encoded[..17], b"world-id/email/v1");
        assert_eq!(&encoded[17..49], &salt);
        assert_eq!(&encoded[49..53], &5_u32.to_be_bytes());
        assert_eq!(&encoded[53..], b"a@b.c");
    }
}
