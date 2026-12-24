#![cfg(feature = "libpq")]
use std::{fs, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::{
    begin_write, ApprovedWritePair, Error, Password, RollbackCertainty as R, TransactionError as E,
    TransactionFailure as F, TypedValue, Value, WriteReason, WriteStage, WriteTransaction,
};
fn fixture() -> (Schema, ApprovedWritePair, Password) {
    let env = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("missing fixture configuration: {name}"))
    };
    let schema = parse_schema(include_str!(
        "../../../examples/postgresql_atomic_writes/billing.xeo"
    ))
    .unwrap();
    let ca = PathBuf::from(env("XEO_PG_TEST_CA"));
    let db = env("XEO_PG_TEST_DB");
    let approval = ApprovedWritePair::new(
        55433,
        &db,
        "xeo_test_writer",
        &ca,
        &schema,
        "add_customer",
        "add_invoice",
    )
    .unwrap();
    let mut secret = fs::read(env("XEO_PG_TEST_WRITER_PASSWORD_FILE")).expect("fixture secret");
    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    let password = Password::new(&secret).expect("fixture secret format");
    secret.fill(0);
    (schema, approval, password)
}
fn bind(schema: &Schema, name: &str, values: Vec<Value>) -> Vec<TypedValue> {
    let plan = schema.inserts().iter().find(|p| p.name() == name).unwrap();
    assert_eq!(values.len(), plan.parameters().len());
    values
        .into_iter()
        .zip(plan.parameters())
        .map(|(v, p)| TypedValue::new(&p.ty, v).unwrap())
        .collect()
}
fn pair(
    schema: &Schema,
    customer: u8,
    invoice: u8,
    reference: u8,
    installments: u8,
) -> (Vec<TypedValue>, Vec<TypedValue>) {
    (
        bind(
            schema,
            "add_customer",
            vec![
                Value::Uuid([customer; 16]),
                Value::Text(format!("owned-{customer}")),
            ],
        ),
        bind(
            schema,
            "add_invoice",
            vec![
                Value::Uuid([invoice; 16]),
                Value::Uuid([reference; 16]),
                Value::U64(u64::MAX),
                Value::U8(installments),
            ],
        ),
    )
}
fn sticky(
    tx: &mut WriteTransaction,
    completed: usize,
    failure: F,
    rollback: R,
    attempt: &[TypedValue],
) {
    assert_eq!(tx.completed(), completed);
    assert_eq!(tx.rollback_status(), Some(rollback));
    assert_eq!(
        tx.insert_next(attempt),
        Err(E::RollbackOnly { failure, rollback })
    );
    assert_eq!(
        tx.insert_next(&[]),
        Err(E::RollbackOnly { failure, rollback })
    );
    assert_eq!(tx.completed(), completed);
    assert_eq!(tx.rollback_status(), Some(rollback));
}
const CONFIRMED: R = R::Confirmed;
#[test]
#[ignore = "fresh isolated TLS writer fixture, exact generated schema, installments<=100 check"]
fn owned_transaction_success_and_sticky_failures() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 1, 2, 1, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    assert_eq!(tx.completed(), 0);
    assert_eq!(tx.rollback_status(), None);
    tx.insert_next(&a).unwrap();
    assert_eq!(tx.completed(), 1);
    tx.insert_next(&b).unwrap();
    assert_eq!(tx.completed(), 2);
    assert_eq!(tx.commit().unwrap().affected_rows(), [1, 1]);
    for (customer, invoice, reference, installments, stage, why) in [
        (1, 3, 1, 42, WriteStage::First, WriteReason::Unique),
        (3, 4, 99, 42, WriteStage::Second, WriteReason::ForeignKey),
        (9, 2, 9, 42, WriteStage::Second, WriteReason::Unique),
        (11, 12, 11, 200, WriteStage::Second, WriteReason::Check),
    ] {
        let (a, b) = pair(&schema, customer, invoice, reference, installments);
        let mut tx = begin_write(&approval, &password).unwrap();
        let failure = F::Statement { stage, reason: why };
        let count = if stage == WriteStage::First {
            assert_eq!(
                tx.insert_next(&a),
                Err(E::Operation {
                    failure,
                    rollback: CONFIRMED
                })
            );
            0
        } else {
            tx.insert_next(&a).unwrap();
            assert_eq!(
                tx.insert_next(&b),
                Err(E::Operation {
                    failure,
                    rollback: CONFIRMED
                })
            );
            1
        };
        sticky(&mut tx, count, failure, CONFIRMED, &b);
        assert!(
            matches!(tx.commit(),Err(E::RollbackOnly{failure:f,rollback:R::Confirmed}) if f==failure)
        );
    }
    // First binding failure before any INSERT; it still ends the active Tx.
    let mut tx = begin_write(&approval, &password).unwrap();
    let failure = F::Binding {
        stage: WriteStage::First,
        error: Error::ParameterCount,
    };
    assert_eq!(
        tx.insert_next(&[]),
        Err(E::Operation {
            failure,
            rollback: CONFIRMED
        })
    );
    sticky(&mut tx, 0, failure, CONFIRMED, &[]);
    assert!(
        matches!(tx.commit(),Err(E::RollbackOnly{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    // Same PostgreSQL UUID representation, different semantic nominal ID.
    let (a, mut b) = pair(&schema, 5, 6, 5, 42);
    let customer_ty = schema
        .inserts()
        .iter()
        .find(|p| p.name() == "add_customer")
        .unwrap()
        .parameters()[0]
        .ty
        .clone();
    b[0] = TypedValue::new(&customer_ty, Value::Uuid([6; 16])).unwrap();
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    let failure = F::Binding {
        stage: WriteStage::Second,
        error: Error::ParameterType,
    };
    assert_eq!(
        tx.insert_next(&b),
        Err(E::Operation {
            failure,
            rollback: CONFIRMED
        })
    );
    sticky(&mut tx, 1, failure, CONFIRMED, &b);
    assert!(
        matches!(tx.commit(),Err(E::RollbackOnly{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    // Corrected parameters after catching invalid count cannot revive a Tx.
    let (a, b) = pair(&schema, 7, 8, 7, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    let failure = F::Binding {
        stage: WriteStage::Second,
        error: Error::ParameterCount,
    };
    assert_eq!(
        tx.insert_next(&[]),
        Err(E::Operation {
            failure,
            rollback: CONFIRMED
        })
    );
    sticky(&mut tx, 1, failure, CONFIRMED, &b);
    assert!(
        matches!(tx.rollback(),Err(E::RollbackOnly{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    // Extra third operation after two healthy INSERTs rolls both back.
    let (a, b) = pair(&schema, 13, 14, 13, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    tx.insert_next(&b).unwrap();
    let failure = F::ExtraOperation;
    assert_eq!(
        tx.insert_next(&a),
        Err(E::Operation {
            failure,
            rollback: CONFIRMED
        })
    );
    sticky(&mut tx, 2, failure, CONFIRMED, &a);
    assert!(matches!(
        tx.commit(),
        Err(E::RollbackOnly {
            failure: F::ExtraOperation,
            rollback: R::Confirmed
        })
    ));
    // Incomplete zero/one commit cannot commit a subset.
    assert!(matches!(
        begin_write(&approval, &password).unwrap().commit(),
        Err(E::Incomplete {
            completed: 0,
            rollback: R::Confirmed
        })
    ));
    let (a, _b) = pair(&schema, 15, 16, 15, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    assert!(matches!(
        tx.commit(),
        Err(E::Incomplete {
            completed: 1,
            rollback: R::Confirmed
        })
    ));
    // Explicit rollback and unresolved Drop after one or two inserts.
    assert!(begin_write(&approval, &password)
        .unwrap()
        .rollback()
        .unwrap()
        .confirmed());
    for (customer, invoice, second, explicit) in [
        (17, 18, false, true),
        (19, 20, true, true),
        (21, 22, false, false),
        (23, 24, true, false),
    ] {
        let (a, b) = pair(&schema, customer, invoice, customer, 42);
        let mut tx = begin_write(&approval, &password).unwrap();
        tx.insert_next(&a).unwrap();
        if second {
            tx.insert_next(&b).unwrap();
        }
        if explicit {
            assert!(tx.rollback().unwrap().confirmed());
        } else {
            drop(tx);
        }
    }
}
#[test]
#[ignore = "isolated TLS writer fixture with invoice INSERT revoked"]
fn owned_second_permission_denied() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 25, 26, 25, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    let failure = F::Statement {
        stage: WriteStage::Second,
        reason: WriteReason::PermissionDenied,
    };
    assert_eq!(
        tx.insert_next(&b),
        Err(E::Operation {
            failure,
            rollback: CONFIRMED
        })
    );
    sticky(&mut tx, 1, failure, CONFIRMED, &b);
    assert!(
        matches!(tx.commit(),Err(E::RollbackOnly{failure:f,rollback:R::Confirmed}) if f==failure)
    );
}
#[test]
#[ignore = "isolated TLS writer fixture with invoice BEFORE INSERT trigger terminating its backend"]
fn owned_second_disconnect_sticky_unconfirmed() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 27, 28, 27, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    let failure = F::Statement {
        stage: WriteStage::Second,
        reason: WriteReason::Other,
    };
    assert_eq!(
        tx.insert_next(&b),
        Err(E::Operation {
            failure,
            rollback: R::Unconfirmed
        })
    );
    sticky(&mut tx, 1, failure, R::Unconfirmed, &b);
    assert!(
        matches!(tx.commit(),Err(E::RollbackOnly{failure:f,rollback:R::Unconfirmed}) if f==failure)
    );
}
#[test]
#[ignore = "isolated TLS writer fixture with actual blocked COMMIT trigger and administrator-controlled backend termination"]
fn owned_commit_disconnect_unknown() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 29, 30, 29, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    tx.insert_next(&b).unwrap();
    assert!(matches!(tx.commit(), Err(E::CommitUnknown)));
}
#[test]
#[ignore = "isolated TLS writer fixture with invoice FK deferred until COMMIT"]
fn owned_commit_deferred_failure_unknown() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 31, 32, 99, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    tx.insert_next(&b).unwrap();
    assert!(matches!(tx.commit(), Err(E::CommitUnknown)));
}
#[test]
#[ignore = "isolated TLS writer fixture with writer temporarily elevated CREATEDB"]
fn owned_begin_role_rejected() {
    let (_schema, approval, password) = fixture();
    assert!(matches!(
        begin_write(&approval, &password),
        Err(E::Begin {
            cleanup_confirmed: true
        })
    ));
}

#[test]
#[ignore = "isolated TLS fixture; admin observes no rows/connection while caught failed handle remains live"]
fn owned_failed_handle_releases_connection_before_commit() {
    use std::io::Write;
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 33, 34, 99, 42);
    let mut tx = begin_write(&approval, &password).unwrap();
    tx.insert_next(&a).unwrap();
    let failure = F::Statement {
        stage: WriteStage::Second,
        reason: WriteReason::ForeignKey,
    };
    assert_eq!(
        tx.insert_next(&b),
        Err(E::Operation {
            failure,
            rollback: R::Confirmed
        })
    );
    assert_eq!(tx.completed(), 1);
    assert_eq!(tx.rollback_status(), Some(R::Confirmed));
    println!("OWNED_STICKY_FAILURE_OBSERVED");
    std::io::stdout().flush().unwrap();
    // Test-only observation window: the poisoned Rust handle stays alive,
    // but the actual connection must already be discarded before this marker.
    std::thread::sleep(std::time::Duration::from_secs(3));
    sticky(&mut tx, 1, failure, R::Confirmed, &b);
    assert!(
        matches!(tx.commit(),Err(E::RollbackOnly{failure:f,rollback:R::Confirmed}) if f==failure)
    );
}
