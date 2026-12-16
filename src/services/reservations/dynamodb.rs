use super::{ActiveRecord, HmacSha256, Key, Pending, Record, ReservationLease, UNAVAILABLE, now};
use crate::{Config, error::Result};
use anyhow::{Context, ensure};
use aws_sdk_dynamodb::{
    Client, config::retry::RetryConfig, primitives::Blob, types::AttributeValue as Value,
};
use email_poc_runtime::{FieldElement, POLICY_ID};
use hmac::Mac;
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::{sync::Semaphore, time::timeout};

type Item = HashMap<String, Value>;
const KEY_ID: &str = "hmac-sha256-v1";
const FORMAT: u64 = 1;
const CONTROL: Key = ([0; 32], 0);
const DEADLINE: Duration = Duration::from_secs(2);

pub(super) struct Table {
    client: Client,
    name: String,
    capacity: Semaphore,
}

impl Table {
    pub(super) async fn connect(config: &Config, name: &str) -> anyhow::Result<Self> {
        let sdk = timeout(
            Duration::from_secs(10),
            aws_config::load_defaults(aws_config::BehaviorVersion::latest()),
        )
        .await
        .context("Timed out loading AWS configuration for reservations")?;
        let mut builder =
            aws_sdk_dynamodb::config::Builder::from(&sdk).retry_config(RetryConfig::disabled());
        if config.requires_provisioned_secrets() {
            // Never send private records to the local S3 endpoint override.
            builder.set_endpoint_url(None);
        }
        let table = Self {
            client: Client::from_conf(builder.build()),
            name: name.to_owned(),
            capacity: Semaphore::new(32),
        };
        let expected = control_item(
            config.environment.as_str(),
            config.work_schema_id,
            config.school_schema_id,
            config
                .uniqueness_key
                .as_deref()
                .context("Missing UNIQUENESS_KEY")?,
        );
        table.verify_control(&expected).await?;
        Ok(table)
    }

    async fn verify_control(&self, expected: &Item) -> anyhow::Result<()> {
        let actual = self.run("startup", self.get(CONTROL)).await?;
        ensure!(
            actual.as_ref() == Some(expected),
            "Reservation table control item missing or incompatible with environment, schemas or uniqueness key"
        );
        Ok(())
    }

    pub(super) async fn run<T>(
        &self,
        operation: &'static str,
        request: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let _permit = self.capacity.try_acquire().map_err(|_| {
            tracing::warn!(operation, "Reservation store saturated");
            UNAVAILABLE
        })?;
        let started = Instant::now();
        let result = timeout(DEADLINE, request).await.map_err(|_| {
            tracing::error!(operation, "Reservation store deadline exceeded");
            UNAVAILABLE
        })?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if matches!(&result, Err(err) if *err == UNAVAILABLE) {
            tracing::error!(operation, elapsed_ms, "Reservation operation failed");
        }
        tracing::debug!(
            operation,
            elapsed_ms,
            outcome = result.as_ref().err().map_or("ok", |e| e.code),
            "Reservation operation"
        );
        result
    }

    async fn get(&self, key: Key) -> Result<Option<Item>> {
        self.client
            .get_item()
            .table_name(&self.name)
            .set_key(Some(keys(key)))
            .consistent_read(true)
            .send()
            .await
            .map(|response| response.item)
            .map_err(|err| {
                tracing::error!(
                    throttled = err
                        .as_service_error()
                        .is_some_and(|e| e.is_provisioned_throughput_exceeded_exception()),
                    "DynamoDB reservation read failed"
                );
                UNAVAILABLE
            })
    }

    pub(super) async fn read(&self, key: Key) -> Result<Option<Record>> {
        self.get(key)
            .await?
            .map(|item| {
                decode(key, &item).ok_or_else(|| {
                    tracing::error!("Invalid DynamoDB reservation record");
                    UNAVAILABLE
                })
            })
            .transpose()
    }

    pub(super) async fn begin(
        &self,
        key: Key,
        propose: impl Fn(Option<Record>) -> Result<ReservationLease>,
    ) -> Result<ReservationLease> {
        for attempt in 0..2 {
            if attempt > 0 {
                // Only a definitive condition failure is safe to retry.
                tokio::time::sleep(Duration::from_millis(rand::random::<u64>() % 25 + 5)).await;
            }
            let current = self.read(key).await?;
            let lease = propose(current)?;
            if self.acquire(&lease, current).await? {
                return Ok(lease);
            }
        }
        Err(UNAVAILABLE)
    }

    async fn acquire(&self, lease: &ReservationLease, current: Option<Record>) -> Result<bool> {
        let request = self.client.put_item().table_name(&self.name);
        let request = match current {
            None => request.condition_expression("attribute_not_exists(u)"),
            Some(row) => request
                .condition_expression("revision = :old")
                .expression_attribute_values(":old", binary(row.revision)),
        };
        self.put(request, lease.key, lease.record()).await
    }

    pub(super) async fn finish(
        &self,
        lease: &ReservationLease,
        replacement: Option<Record>,
        commit: bool,
    ) -> Result<bool> {
        let guard = "revision = :id AND attribute_exists(pending)";
        if let Some(record) = replacement {
            let mut request = self
                .client
                .put_item()
                .table_name(&self.name)
                .expression_attribute_values(":id", binary(lease.id));
            request = if commit {
                request.condition_expression(format!("{guard} AND pending.lease_until > :now AND pending.#next.active_until > :now"))
                    .expression_attribute_names("#next", "next")
                    .expression_attribute_values(":now", number(now()))
            } else {
                request.condition_expression(guard)
            };
            return self.put(request, lease.key, record).await;
        }

        // Failed first enrollment or an already expired previous owner.
        let result = timeout(
            Duration::from_secs(1),
            self.client
                .delete_item()
                .table_name(&self.name)
                .set_key(Some(keys(lease.key)))
                .condition_expression(guard)
                .expression_attribute_values(":id", binary(lease.id))
                .send(),
        )
        .await;
        match result {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(err))
                if err
                    .as_service_error()
                    .is_some_and(|e| e.is_conditional_check_failed_exception()) =>
            {
                Ok(false)
            }
            _ => self.reconcile(lease.key, None).await,
        }
    }

    async fn put(
        &self,
        request: aws_sdk_dynamodb::operation::put_item::builders::PutItemFluentBuilder,
        key: Key,
        row: Record,
    ) -> Result<bool> {
        let result = timeout(
            Duration::from_secs(1),
            request.set_item(Some(encode(key, row))).send(),
        )
        .await;
        match result {
            Ok(Ok(_)) => Ok(true),
            Ok(Err(err))
                if err
                    .as_service_error()
                    .is_some_and(|e| e.is_conditional_check_failed_exception()) =>
            {
                Ok(false)
            }
            _ => self.reconcile(key, Some(row)).await,
        }
    }

    // A lost response can mean a successful write. Never replay a mutation or
    // release a credential based only on a matching subject.
    async fn reconcile(&self, key: Key, expected: Option<Record>) -> Result<bool> {
        tracing::warn!("Uncertain DynamoDB reservation write, reading back");
        if self.read(key).await? == expected {
            Ok(true)
        } else {
            Err(UNAVAILABLE)
        }
    }
}

fn binary(value: [u8; 32]) -> Value {
    Value::B(Blob::new(value))
}

fn number(value: u64) -> Value {
    Value::N(value.to_string())
}

fn keys((u, schema): Key) -> Item {
    Item::from([
        ("u".into(), binary(u)),
        ("issuer_schema_id".into(), number(schema)),
    ])
}

fn base(key: Key) -> Item {
    let mut item = keys(key);
    item.insert("format_version".into(), number(FORMAT));
    item.insert("key_id".into(), Value::S(KEY_ID.into()));
    item
}

fn control_item(environment: &str, work: u64, school: u64, key: &[u8; 32]) -> Item {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts a 32-byte key");
    mac.update(b"WORLD-ID/EMAIL/RESERVATIONS/CHECK/v1");
    let mut item = base(CONTROL);
    item.insert(
        "key_check".into(),
        binary(mac.finalize().into_bytes().into()),
    );
    item.insert("environment".into(), Value::S(environment.into()));
    item.insert("work_schema_id".into(), number(work));
    item.insert("school_schema_id".into(), number(school));
    item
}

fn encode_active(record: ActiveRecord) -> Value {
    Value::M(Item::from([
        ("sub".into(), binary(record.subject)),
        ("genesis_issued_at".into(), number(record.genesis_issued_at)),
        ("active_until".into(), number(record.active_until)),
        ("policy_version".into(), number(POLICY_ID)),
    ]))
}

fn encode(key: Key, record: Record) -> Item {
    let mut item = base(key);
    item.insert("revision".into(), binary(record.revision));
    item.insert("purge_at".into(), number(record.purge_at()));
    if let Some(active) = record.active {
        item.insert("active".into(), encode_active(active));
    }
    if let Some(pending) = record.pending {
        item.insert(
            "pending".into(),
            Value::M(Item::from([
                ("lease_until".into(), number(pending.lease_until)),
                ("next".into(), encode_active(pending.next)),
            ])),
        );
    }
    item
}

fn bytes(value: &Value) -> Option<[u8; 32]> {
    value.as_b().ok()?.as_ref().try_into().ok()
}

fn seconds(value: &Value) -> Option<u64> {
    let n = value.as_n().ok()?.parse().ok()?;
    (n > 0).then_some(n)
}

fn decode_active(value: &Value) -> Option<ActiveRecord> {
    let map = value.as_m().ok()?;
    let record = ActiveRecord {
        subject: bytes(map.get("sub")?)?,
        genesis_issued_at: seconds(map.get("genesis_issued_at")?)?,
        active_until: seconds(map.get("active_until")?)?,
    };
    (record.subject != [0; 32]
        && FieldElement::from_be_bytes(&record.subject).is_ok()
        && record.genesis_issued_at < record.active_until)
        .then_some(record)
}

fn decode(key: Key, item: &Item) -> Option<Record> {
    let active = match item.get("active") {
        Some(value) => Some(decode_active(value)?),
        None => None,
    };
    let pending = match item.get("pending") {
        Some(value) => {
            let map = value.as_m().ok()?;
            let next = decode_active(map.get("next")?)?;
            let lease_until = seconds(map.get("lease_until")?)?;
            if lease_until > next.active_until
                || active.is_some_and(|a| {
                    !super::constant_time_eq(&a.subject, &next.subject)
                        || a.genesis_issued_at != next.genesis_issued_at
                        || a.active_until > next.active_until
                        || a.active_until < lease_until
                })
            {
                return None;
            }
            Some(Pending { lease_until, next })
        }
        None if active.is_some() => None,
        None => return None,
    };
    let record = Record {
        revision: bytes(item.get("revision")?)?,
        active,
        pending,
    };
    // Reject unknown fields, key/format/policy changes and inconsistent TTLs.
    (encode(key, record) == *item).then_some(record)
}

#[cfg(test)]
mod tests;
