//! One regional table per issuer deployment. TTL is cleanup, never authorization.
use super::{
    challenges::{Challenges, PendingChallenge},
    evidence::{CLOCK_SKEW_SECS, MAX_EVIDENCE_AGE_SECS},
    now, random_token,
    reservations::{ActiveRecord, EVIDENCE_ALREADY_USED, Reservation, Reservations},
};
use crate::error::{Error, Result};
use aws_sdk_dynamodb::{
    Client,
    operation::transact_write_items::TransactWriteItemsError,
    types::{AttributeValue as Av, Put, ReturnValue, TransactWriteItem},
};
use std::sync::{Mutex, PoisonError};

const UNAVAILABLE: Error =
    Error::unavailable("storage_unavailable", "Issuer state is unavailable.");
const GONE: Error = Error::gone(
    "challenge_not_found",
    "The challenge is unknown, used, or expired. Request a new one.",
);
const CONFLICT: Error = Error::conflict(
    "reservation_changed",
    "Another issuance changed this reservation. Sign in again.",
    true,
);

pub enum Storage {
    Local(Mutex<(Challenges, Reservations)>),
    Dynamo { client: Client, table: String },
}

fn number(value: u64) -> Av {
    Av::N(value.to_string())
}

impl Storage {
    pub async fn open(table: Option<&str>) -> anyhow::Result<Self> {
        let Some(table) = table else {
            tracing::warn!("Loopback demo: issuance state is in memory only");
            return Ok(Self::Local(Mutex::default()));
        };
        let sdk = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
        let store = Self::Dynamo {
            client: Client::new(&sdk),
            table: table.to_owned(),
        };
        store.ready().await?;
        Ok(store)
    }

    pub async fn ready(&self) -> Result<()> {
        if let Self::Dynamo { client, table } = self {
            client
                .get_item()
                .table_name(table)
                .key("pk", Av::S("health".into()))
                .send()
                .await
                .map_err(|_| UNAVAILABLE)?;
        }
        Ok(())
    }

    pub fn prune(&self) {
        if let Self::Local(state) = self {
            let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
            state.0.prune();
            state.1.prune(now());
        }
    }

    pub async fn create(&self, challenge: &PendingChallenge) -> Result<String> {
        let id = random_token();
        match self {
            Self::Local(state) => state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .0
                .insert(id.clone(), challenge.clone())?,
            Self::Dynamo { client, table } => {
                let data = serde_json::to_string(challenge).map_err(|_| UNAVAILABLE)?;
                client
                    .put_item()
                    .table_name(table)
                    .item("pk", Av::S(format!("challenge#{id}")))
                    .item("payload", Av::S(data))
                    .item("expiresAt", number(challenge.expires))
                    .condition_expression("attribute_not_exists(pk)")
                    .send()
                    .await
                    .map_err(|_| UNAVAILABLE)?;
            }
        }
        Ok(id)
    }

    // DeleteItem with ALL_OLD gives exactly one replica the statement. Even a failed
    // ownership check spends the challenge, but does not reserve the email.
    pub async fn take(&self, id: &str) -> Result<PendingChallenge> {
        match self {
            Self::Local(state) => state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .0
                .take(id),
            Self::Dynamo { client, table } => {
                if id.len() != 43 {
                    return Err(GONE);
                }
                let item = client
                    .delete_item()
                    .table_name(table)
                    .key("pk", Av::S(format!("challenge#{id}")))
                    .condition_expression("expiresAt > :now")
                    .expression_attribute_values(":now", number(now()))
                    .return_values(ReturnValue::AllOld)
                    .send()
                    .await
                    .map_err(|err| {
                        if err
                            .as_service_error()
                            .is_some_and(|e| e.is_conditional_check_failed_exception())
                        {
                            GONE
                        } else {
                            UNAVAILABLE
                        }
                    })?
                    .attributes
                    .ok_or(GONE)?;
                let data = item
                    .get("payload")
                    .ok_or(UNAVAILABLE)?
                    .as_s()
                    .map_err(|_| UNAVAILABLE)?;
                let challenge: PendingChallenge =
                    serde_json::from_str(data).map_err(|_| UNAVAILABLE)?;
                if challenge.expires <= now() {
                    return Err(GONE);
                }
                Ok(challenge)
            }
        }
    }

    pub async fn reserve_and_sign<T>(
        &self,
        request: &Reservation,
        deadline: u64,
        sign: impl FnOnce(u64, u64) -> Result<T>,
    ) -> Result<T> {
        let (client, table) = match self {
            Self::Local(state) => {
                let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
                let time = now();
                if time >= deadline {
                    return Err(GONE);
                }
                return state.1.reserve_and_sign(request, time, sign);
            }
            Self::Dynamo { client, table } => (client, table),
        };
        let key = Av::S(format!(
            "reservation#{}#{}",
            request.issuer_schema_id,
            hex::encode(request.uniqueness_id)
        ));
        let current = client
            .get_item()
            .table_name(table)
            .key("pk", key.clone())
            .consistent_read(true)
            .send()
            .await
            .map_err(|_| UNAVAILABLE)?
            .item;
        let mut write = Put::builder().table_name(table).item("pk", key);
        let existing: Option<ActiveRecord> = if let Some(item) = current {
            let revision = item.get("revision").ok_or(UNAVAILABLE)?;
            write = write
                .condition_expression("revision = :previous")
                .expression_attribute_values(":previous", revision.clone());
            let data = item
                .get("payload")
                .ok_or(UNAVAILABLE)?
                .as_s()
                .map_err(|_| UNAVAILABLE)?;
            Some(serde_json::from_str(data).map_err(|_| UNAVAILABLE)?)
        } else {
            write = write.condition_expression("attribute_not_exists(pk)");
            None
        };
        let time = now();
        if time >= deadline {
            return Err(GONE);
        }
        let next = request.transition(existing, time)?;
        // Never release a signature before the revision check and the global nonce claim commit.
        let signed = sign(next.genesis_issued_at, next.active_until)?;
        let reservation = write
            .item("revision", Av::S(random_token()))
            .item(
                "payload",
                Av::S(serde_json::to_string(&next).map_err(|_| UNAVAILABLE)?),
            )
            .item(
                "expiresAt",
                number(next.active_until + MAX_EVIDENCE_AGE_SECS + CLOCK_SKEW_SECS),
            )
            .build()
            .map_err(|_| UNAVAILABLE)?;
        let replay = Put::builder()
            .table_name(table)
            .item(
                "pk",
                Av::S(format!("replay#{}", hex::encode(request.replay_tag))),
            )
            .item("expiresAt", number(request.replay_until + CLOCK_SKEW_SECS))
            .condition_expression("attribute_not_exists(pk)")
            .build()
            .map_err(|_| UNAVAILABLE)?;
        client
            .transact_write_items()
            .transact_items(TransactWriteItem::builder().put(replay).build())
            .transact_items(TransactWriteItem::builder().put(reservation).build())
            .send()
            .await
            .map_err(|err| {
                if let Some(TransactWriteItemsError::TransactionCanceledException(cancel)) =
                    err.as_service_error()
                {
                    for (index, reason) in cancel.cancellation_reasons().iter().enumerate() {
                        match reason.code() {
                            Some("ConditionalCheckFailed") if index == 0 => {
                                return EVIDENCE_ALREADY_USED;
                            }
                            Some("ConditionalCheckFailed" | "TransactionConflict") => {
                                return CONFLICT;
                            }
                            _ => (),
                        }
                    }
                }
                UNAVAILABLE
            })?;
        Ok(signed)
    }
}
