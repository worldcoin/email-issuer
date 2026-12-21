use crate::error::{Error, Result};
use email_poc_runtime::{
    CONTEXT_ENROLL_LABEL, CONTEXT_REISSUE_LABEL, CONTEXT_RENEW_LABEL, FieldElement,
    context_from_label,
};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const INVALID_SUBJECT: Error = Error::bad_request("invalid_subject", "Invalid account commitment.");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Work,
    School,
}

impl Category {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Work => "work",
            Self::School => "school",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    #[default]
    Enroll,
    Renew,
    Reissue,
}

impl Operation {
    /// Returns the WIP-103 §3.4 domain-separated `context` field element for this operation.
    pub fn context_field(self) -> FieldElement {
        let label = match self {
            Self::Enroll => CONTEXT_ENROLL_LABEL,
            Self::Renew => CONTEXT_RENEW_LABEL,
            Self::Reissue => CONTEXT_REISSUE_LABEL,
        };
        context_from_label(label).expect("static WIP-103 context label is valid")
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    #[default]
    Google,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    Staging,
    Production,
}

impl Environment {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }

    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

impl FromStr for Environment {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "staging" => Ok(Self::Staging),
            "production" => Ok(Self::Production),
            _ => anyhow::bail!("ENVIRONMENT must be 'staging' or 'production'"),
        }
    }
}

/// Validated non-zero BN254 field element parsed from `0x` + 64 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Subject(FieldElement);

impl fmt::Debug for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subject([redacted])")
    }
}

impl Subject {
    pub fn parse(value: &str) -> Result<Self> {
        if !value
            .strip_prefix("0x")
            .is_some_and(|hex| is_lowercase_hex(hex, 64))
        {
            return Err(INVALID_SUBJECT);
        }
        let field: FieldElement = value.parse().map_err(|_| INVALID_SUBJECT)?;
        if field == FieldElement::ZERO {
            return Err(INVALID_SUBJECT);
        }
        Ok(Self(field))
    }

    pub const fn as_field(self) -> FieldElement {
        self.0
    }

    pub fn to_bytes(self) -> [u8; 32] {
        self.0.to_be_bytes()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubjectsInput {
    pub work: Option<String>,
    pub school: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct Subjects {
    pub work: Option<Subject>,
    pub school: Option<Subject>,
}

impl Subjects {
    pub fn parse(input: SubjectsInput) -> Result<Self> {
        let work = input.work.as_deref().map(Subject::parse).transpose()?;
        let school = input.school.as_deref().map(Subject::parse).transpose()?;
        if work.is_none() && school.is_none() {
            return Err(Error::bad_request(
                "missing_subject",
                "Provide at least one work or school subject.",
            ));
        }
        Ok(Self { work, school })
    }

    pub const fn for_category(self, category: Category) -> Option<Subject> {
        match category {
            Category::Work => self.work,
            Category::School => self.school,
        }
    }

    pub const fn field_for(self, category: Category) -> FieldElement {
        match self.for_category(category) {
            Some(subject) => subject.as_field(),
            None => FieldElement::ZERO,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnrollmentRequest {
    #[serde(default)]
    pub provider: Provider,
    pub return_url: String,
    pub code_challenge: String,
    pub subjects: SubjectsInput,
    pub preferred_category: Option<Category>,
    #[serde(default)]
    pub operation: Operation,
}

#[derive(Deserialize)]
pub struct StartQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnershipSubmission {
    pub subject: String,
    pub proof: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BindingChallenge {
    pub challenge_id: String,
    pub nonce: String,
    pub context: String,
    pub operation: Operation,
    pub category: Category,
    pub category_mask: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    pub issuer_schema_id: u64,
    pub expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChallengeRequest {
    pub callback_code: String,
}

#[derive(Deserialize)]
pub struct Callback {
    pub state: Option<String>,
    pub code: Option<String>,
    pub error: Option<String>,
}

pub(crate) fn is_lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn format_rfc3339(unix_secs: u64) -> String {
    let clamped = i64::try_from(unix_secs).unwrap_or(i64::MAX);
    OffsetDateTime::from_unix_timestamp(clamped)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
        .format(&Rfc3339)
        .expect("RFC 3339 formatting succeeds")
}
