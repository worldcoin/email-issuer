use super::now;
use crate::{
    error::{Error, Result},
    requests::Operation,
};
use email_poc_runtime::{EvidenceStatement, FieldElement};
use rand::rngs::OsRng;
use std::{collections::HashMap, time::Duration};

pub const CHALLENGE_LIFETIME: Duration = Duration::from_secs(120);
pub const MAX_ACTIVE_CHALLENGES: usize = 1024;

/// Retain only the verified public statement. The context binds the full proof digest.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct PendingChallenge {
    pub operation: Operation,
    pub issuer_schema_id: u64,
    pub statement: EvidenceStatement,
    pub nonce: FieldElement,
    pub context: FieldElement,
    pub expires: u64,
    pub uniqueness_id: [u8; 32],
}

impl PendingChallenge {
    pub fn new(
        operation: Operation,
        issuer_schema_id: u64,
        mut statement: EvidenceStatement,
        context: FieldElement,
        expires: u64,
        uniqueness_id: [u8; 32],
    ) -> Self {
        // Only the keyed handle is needed after proof verification.
        statement.digest = FieldElement::ZERO;
        Self {
            operation,
            issuer_schema_id,
            statement,
            nonce: random_nonzero_field(),
            context,
            expires,
            uniqueness_id,
        }
    }
}

#[derive(Default)]
pub struct Challenges {
    entries: HashMap<String, PendingChallenge>,
}

impl Challenges {
    pub fn insert(&mut self, id: String, challenge: PendingChallenge) -> Result<()> {
        self.prune();
        if self.entries.len() >= MAX_ACTIVE_CHALLENGES {
            return Err(Error::too_many_requests(
                "too_many_challenges",
                "Too many pending requests. Try again in two minutes.",
            ));
        }
        self.entries.insert(id, challenge);
        Ok(())
    }

    /// Removes and returns the challenge, so a second redemption fails.
    pub fn take(&mut self, id: &str) -> Result<PendingChallenge> {
        let challenge = self.entries.remove(id).ok_or(Error::gone(
            "challenge_not_found",
            "The challenge is unknown, used, or expired. Request a new one.",
        ))?;
        if challenge.expires <= now() {
            return Err(Error::gone(
                "challenge_expired",
                "The challenge expired. Request a new one.",
            ));
        }
        Ok(challenge)
    }

    pub fn prune(&mut self) {
        let now = now();
        self.entries.retain(|_, challenge| challenge.expires > now);
    }
}

/// Uniform non-zero BN254 field element from the OS CSPRNG.
fn random_nonzero_field() -> FieldElement {
    loop {
        let value = FieldElement::random(&mut OsRng);
        if value != FieldElement::ZERO {
            return value;
        }
    }
}
