#![cfg(feature = "libpq")]
use std::{fs, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::{
    write_pair, ApprovedWritePair, Password, TypedValue, Value, WriteError, WriteReason, WriteStage,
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
    ref_id: u8,
    installments: u8,
    email: &str,
) -> (Vec<TypedValue>, Vec<TypedValue>) {
    (
        bind(
            schema,
            "add_customer",
            vec![Value::Uuid([customer; 16]), Value::Text(email.into())],
        ),
        bind(
            schema,
            "add_invoice",
            vec![
                Value::Uuid([invoice; 16]),
                Value::Uuid([ref_id; 16]),
                Value::U64(u64::MAX),
                Value::U8(installments),
            ],
        ),
    )
}
#[test]
#[ignore = "requires fresh isolated TLS writer fixture with exact generated schema and stricter installments<=100 check"]
fn atomic_write_pair_success_and_rollback() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 1, 2, 1, 42, "x'; DROP TABLE customers; --");
    assert_eq!(
        write_pair(&approval, &password, &a, &b)
            .unwrap()
            .affected_rows(),
        [1, 1]
    );
    for (customer, invoice, reference, installments, email, stage, reason) in [
        (
            3,
            4,
            99,
            42,
            "fk",
            WriteStage::Second,
            WriteReason::ForeignKey,
        ),
        (
            5,
            2,
            5,
            42,
            "unique",
            WriteStage::Second,
            WriteReason::Unique,
        ),
        (
            6,
            7,
            6,
            200,
            "check",
            WriteStage::Second,
            WriteReason::Check,
        ),
        (1, 8, 1, 42, "first", WriteStage::First, WriteReason::Unique),
    ] {
        let (a, b) = pair(&schema, customer, invoice, reference, installments, email);
        assert!(
            matches!(write_pair(&approval,&password,&a,&b),Err(WriteError::Statement{stage:s,reason:r}) if s==stage&&r==reason)
        );
    }
    let (a, mut b) = pair(&schema, 17, 18, 17, 42, "invalid");
    b.pop();
    assert!(matches!(
        write_pair(&approval, &password, &a, &b),
        Err(WriteError::Preflight {
            stage: WriteStage::Second,
            error: xeo_postgres::Error::ParameterCount
        })
    ));
}
#[test]
#[ignore = "explicit isolated fixture with invoice INSERT privilege revoked"]
fn second_insert_permission_denied() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 9, 10, 9, 42, "permission");
    assert!(matches!(
        write_pair(&approval, &password, &a, &b),
        Err(WriteError::Statement {
            stage: WriteStage::Second,
            reason: WriteReason::PermissionDenied
        })
    ));
}
#[test]
#[ignore = "explicit isolated fixture with invoice FK deferred until COMMIT"]
fn commit_failure_is_unknown() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 11, 12, 99, 42, "commit");
    assert!(matches!(
        write_pair(&approval, &password, &a, &b),
        Err(WriteError::CommitUnknown)
    ));
}
#[test]
#[ignore = "explicit isolated fixture with BEFORE INSERT invoice trigger returning NULL"]
fn second_insert_zero_rows_rolls_back() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 13, 14, 13, 42, "zero");
    assert!(matches!(
        write_pair(&approval, &password, &a, &b),
        Err(WriteError::Statement {
            stage: WriteStage::Second,
            reason: WriteReason::AffectedRows
        })
    ));
}
#[test]
#[ignore = "explicit isolated fixture with BEFORE INSERT invoice trigger terminating its own backend"]
fn second_insert_disconnect_is_unconfirmed_rollback() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 15, 16, 15, 42, "disconnect");
    assert!(matches!(
        write_pair(&approval, &password, &a, &b),
        Err(WriteError::RollbackFailed {
            stage: WriteStage::Second
        })
    ));
}
#[test]
#[ignore = "explicit isolated fixture with deferred COMMIT trigger blocked and backend terminated by fixture administrator"]
fn commit_disconnect_is_unknown() {
    let (schema, approval, password) = fixture();
    let (a, b) = pair(&schema, 17, 18, 17, 42, "commit_disconnect");
    assert!(matches!(
        write_pair(&approval, &password, &a, &b),
        Err(WriteError::CommitUnknown)
    ));
}
