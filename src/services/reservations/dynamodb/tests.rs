use super::*;
use crate::{
    requests::Operation::*,
    services::reservations::{Backend, EMAIL_ALREADY_CLAIMED, LEASE_LOST, Reservations, propose},
};
use aws_sdk_dynamodb::{
    config::{Credentials, Region},
    types::{AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType},
};

#[test]
fn rejects_malformed_records_and_unknown_versions() {
    let key = ([7; 32], 1);
    let lease = propose(key, None, &[1; 32], Enroll, 100, 100).unwrap();
    let row = lease.record();
    let item = encode(key, row);
    assert!(decode(key, &item) == Some(row));
    for (field, invalid) in [
        ("revision", Value::B(Blob::new([1; 31]))),
        ("format_version", number(2)),
        ("purge_at", number(1)),
        ("key_id", Value::S("unknown".into())),
        ("pending", Value::M(Item::new())),
    ] {
        let mut bad = item.clone();
        bad.insert(field.into(), invalid);
        assert!(decode(key, &bad).is_none());
    }
}

fn local(name: &str) -> Reservations {
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version_latest()
        .endpoint_url("http://127.0.0.1:18000")
        .region(Region::new("us-east-1"))
        .credentials_provider(Credentials::new("local", "local", None, None, "test"))
        .retry_config(RetryConfig::disabled())
        .build();
    Reservations::new(Backend::Dynamo(Table {
        client: Client::from_conf(config),
        name: name.into(),
        capacity: Semaphore::new(32),
    }))
}

fn table(store: &Reservations) -> &Table {
    let Backend::Dynamo(table) = &store.backend else {
        unreachable!()
    };
    table
}

#[tokio::test]
#[ignore = "requires DynamoDB Local on 127.0.0.1:18000"]
async fn dynamodb_local_concurrent_issuers_and_recovery() {
    let name = format!("reservations-{}", rand::random::<u64>());
    let a = local(&name);
    let b = local(&name);
    let db = table(&a);
    let mut create = db
        .client
        .create_table()
        .table_name(&name)
        .billing_mode(BillingMode::PayPerRequest);
    for (field, kind, role) in [
        ("u", ScalarAttributeType::B, KeyType::Hash),
        ("issuer_schema_id", ScalarAttributeType::N, KeyType::Range),
    ] {
        create = create
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name(field)
                    .attribute_type(kind)
                    .build()
                    .unwrap(),
            )
            .key_schema(
                KeySchemaElement::builder()
                    .attribute_name(field)
                    .key_type(role)
                    .build()
                    .unwrap(),
            );
    }
    create.send().await.unwrap();

    let expected = control_item("staging", 65001, 65002, &[1; 32]);
    assert!(db.verify_control(&expected).await.is_err());
    db.client
        .put_item()
        .table_name(&name)
        .set_item(Some(expected.clone()))
        .condition_expression("attribute_not_exists(u)")
        .send()
        .await
        .unwrap();
    db.verify_control(&expected).await.unwrap();
    for wrong in [
        control_item("production", 65001, 65002, &[1; 32]),
        control_item("staging", 65002, 65001, &[1; 32]),
        control_item("staging", 65001, 65002, &[2; 32]),
    ] {
        assert!(db.verify_control(&wrong).await.is_err());
    }

    let (u, schema) = ([7; 32], 65001);
    let t = now() - 120;
    let (left, right) = tokio::join!(
        a.begin(u, schema, &[1; 32], Enroll, t),
        b.begin(u, schema, &[2; 32], Enroll, t)
    );
    let (first, owner, other) = match (left, right) {
        (Ok(lease), Err(EMAIL_ALREADY_CLAIMED)) => (lease, [1; 32], [2; 32]),
        (Err(EMAIL_ALREADY_CLAIMED), Ok(lease)) => (lease, [2; 32], [1; 32]),
        results => panic!("Expected exactly one winner, got {results:?}"),
    };
    assert!(db.reconcile(first.key, Some(first.record())).await.unwrap());
    let mut different = first.record();
    different.revision = [0; 32];
    assert!(db.reconcile(first.key, Some(different)).await.is_err());
    a.rollback(&first).await.unwrap();
    let second = b.begin(u, schema, &owner, Enroll, t).await.unwrap();
    assert_eq!(a.commit(&first).await.unwrap_err(), LEASE_LOST);
    assert_eq!(a.rollback(&first).await.unwrap_err(), LEASE_LOST);
    b.commit(&second).await.unwrap();
    assert_eq!(b.rollback(&second).await.unwrap_err(), LEASE_LOST);

    let restarted = local(&name);
    assert_eq!(
        restarted
            .begin(u, schema, &other, Enroll, t)
            .await
            .unwrap_err(),
        EMAIL_ALREADY_CLAIMED
    );
    let school = restarted
        .begin(u, schema + 1, &other, Enroll, t)
        .await
        .unwrap();
    restarted.commit(&school).await.unwrap();
    let renew = restarted
        .begin(u, schema, &owner, Renew, t + 60)
        .await
        .unwrap();
    restarted.rollback(&renew).await.unwrap();
    let recovery = a.begin(u, schema, &owner, Reissue, t + 60).await.unwrap();
    assert_eq!(recovery.expires_at(), second.expires_at());
    a.commit(&recovery).await.unwrap();
    let renewed = b.begin(u, schema, &owner, Renew, t + 60).await.unwrap();
    assert_eq!(renewed.genesis_issued_at(), t);
    assert_eq!(renewed.expires_at(), second.expires_at() + 60);
    b.commit(&renewed).await.unwrap();

    // Leave the expired item present, as DynamoDB TTL does.
    let expired = Record::committed(ActiveRecord {
        subject: owner,
        genesis_issued_at: 1,
        active_until: t,
    });
    db.client
        .put_item()
        .table_name(&name)
        .set_item(Some(encode(first.key, expired)))
        .send()
        .await
        .unwrap();
    let (left, right) = tokio::join!(
        a.begin(u, schema, &other, Enroll, now()),
        b.begin(u, schema, &owner, Enroll, now())
    );
    let claimed = match (left, right) {
        (Ok(lease), Err(EMAIL_ALREADY_CLAIMED)) | (Err(EMAIL_ALREADY_CLAIMED), Ok(lease)) => lease,
        results => panic!("Expected exactly one takeover, got {results:?}"),
    };
    restarted.commit(&claimed).await.unwrap();

    // A delayed worker may still believe it has time left. Check the stored
    // deadline too, before another worker replaces the expired lease.
    let stale = a.begin([9; 32], schema, &owner, Enroll, t).await.unwrap();
    let mut stale_row = stale.record();
    stale_row.pending.as_mut().unwrap().lease_until = t;
    db.client
        .put_item()
        .table_name(&name)
        .set_item(Some(encode(stale.key, stale_row)))
        .send()
        .await
        .unwrap();
    assert_eq!(a.commit(&stale).await.unwrap_err(), LEASE_LOST);
    let takeover = b
        .begin([9; 32], schema, &other, Enroll, now())
        .await
        .unwrap();
    assert_eq!(a.rollback(&stale).await.unwrap_err(), LEASE_LOST);
    b.commit(&takeover).await.unwrap();
    db.client
        .delete_table()
        .table_name(&name)
        .send()
        .await
        .unwrap();
    assert_eq!(
        a.begin(u, schema, &owner, Enroll, t).await.unwrap_err(),
        UNAVAILABLE
    );
}
