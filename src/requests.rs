use email_poc_runtime::{EvidenceProof, FieldElement};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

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
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::Renew => "renew",
            Self::Reissue => "reissue",
        }
    }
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChallengeRequest {
    #[serde(default)]
    pub operation: Operation,
    /// Breaks an enrollment tie. Mandatory and binding for renew and reissue.
    pub preferred_category: Option<Category>,
    pub evidence: EvidenceProof,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Challenge {
    pub challenge_id: String,
    /// WIP-103 `nonce`, `0x` + 64 hex digits.
    pub nonce: String,
    /// WIP-103 `context` bound to the deployment, operation, schema, and evidence digest.
    pub context: String,
    pub operation: Operation,
    pub category: Category,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    pub issuer_schema_id: u64,
    pub expires_at: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRequest {
    pub challenge_id: String,
    pub subject: FieldElement,
    /// Random 32-byte opening for the selected schema only, lowercase hex.
    pub opening: String,
    /// Standard Base64 CBOR WIP-103 ownership proof for the selected subject.
    pub ownership_proof: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialResponse {
    /// Standard Base64-encoded UTF-8 JSON bytes of `world_id_primitives::Credential`.
    pub credential: String,
    pub category: Category,
    pub issuer_schema_id: u64,
    pub operation: Operation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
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
