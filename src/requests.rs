use crate::error::{Error, Result};
use email_poc_runtime::FieldElement;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Validated non-zero BN254 field element encoded as `0x` + 64 lowercase hex digits.
#[derive(Clone, PartialEq, Eq)]
pub struct Subject {
    hex: String,
    field: FieldElement,
    bytes: [u8; 32],
}

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subject([redacted])")
    }
}

impl Subject {
    pub fn parse(value: &str) -> Result<Self> {
        let is_canonical_hex = value.len() == 66
            && value.starts_with("0x")
            && value[2..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !is_canonical_hex {
            return Err(Error::bad_request("Invalid account commitment."));
        }

        let field: FieldElement = value
            .parse()
            .map_err(|_| Error::bad_request("Invalid account commitment."))?;
        if field == FieldElement::ZERO {
            return Err(Error::bad_request("Invalid account commitment."));
        }

        Ok(Self {
            hex: value.to_owned(),
            field,
            bytes: field.to_be_bytes(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.hex
    }

    pub const fn as_field(&self) -> FieldElement {
        self.field
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollmentRequest {
    pub return_url: String,
    pub code_challenge: String,
    pub subject: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeRequest {
    pub verifier: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnershipSubmission {
    pub subject: String,
    pub proof: String,
}

#[derive(Clone, Serialize)]
pub struct BindingChallenge {
    pub nonce: String,
    pub context: String,
}

#[derive(Deserialize)]
pub struct Callback {
    pub state: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
}
