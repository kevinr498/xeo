#![cfg(feature = "libpq")]
use std::{
    io::Write,
    path::Path,
    time::{Duration, Instant},
};
use xeo_compiler::db;
use xeo_postgres::{begin_read_plan, ApprovedReadPlan, Password, TypedValue, Value};
fn schema() -> db::Schema {
    let source = include_str!("../../../examples/postgresql_native_input_read/billing.xeo");
    db::parse_schema(source.split_once("input invoice:InvoiceId").unwrap().0).unwrap()
}
#[test]
#[ignore = "Requires isolated PostgreSQL TLS fixture and independent administrative updater"]
fn read_plan_repeatable_snapshot_live() {
    let db = std::env::var("XEO_PG_TEST_DB").unwrap();
    let ca = std::env::var("XEO_PG_TEST_CA").unwrap();
    let secret = std::env::var("XEO_PG_TEST_READER_PASSWORD_FILE").unwrap();
    let role = std::env::var("XEO_PG_READ_ROLE").unwrap_or_else(|_| "xeo_test_reader".into());
    let port = std::env::var("XEO_PG_READ_PORT")
        .unwrap_or_else(|_| "55433".into())
        .parse::<u16>()
        .unwrap();
    assert!([55433, 55434].contains(&port));
    let release = std::env::var("XEO_PG_READ_SNAPSHOT_RELEASE").unwrap();
    assert!(!Path::new(&release).exists());
    let schema = schema();
    let approved = ApprovedReadPlan::new(
        port,
        &db,
        &role,
        Path::new(&ca),
        &schema,
        &["rate_cents", "rate_cents"],
    )
    .unwrap();
    let pw = std::fs::read_to_string(secret).unwrap();
    let pw = Password::new(pw.trim_end_matches(['\r', '\n']).as_bytes()).unwrap();
    let key = || {
        TypedValue::new(
            &schema
                .queries()
                .iter()
                .find(|q| q.name == "rate_cents")
                .unwrap()
                .parameters[0]
                .ty,
            Value::U64(8),
        )
        .unwrap()
    };
    let mut tx = begin_read_plan(&approved, &pw).unwrap();
    assert!(matches!(
        tx.read_next(&[key()]).unwrap().value(),
        Value::U64(42)
    ));
    println!("READ_SNAPSHOT_FIRST_OBSERVED");
    std::io::stdout().flush().unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !Path::new(&release).is_file() {
        assert!(Instant::now() < deadline, "snapshot release not received");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(
        tx.read_next(&[key()]).unwrap().value(),
        Value::U64(42)
    ));
    assert_eq!(tx.commit().unwrap().lookups(), 2);
    let mut fresh = begin_read_plan(&approved, &pw).unwrap();
    assert!(matches!(
        fresh.read_next(&[key()]).unwrap().value(),
        Value::U64(43)
    ));
    assert!(matches!(
        fresh.read_next(&[key()]).unwrap().value(),
        Value::U64(43)
    ));
    assert_eq!(fresh.commit().unwrap().lookups(), 2);
    println!("READ_SNAPSHOT_CONFIRMED_42_42_FRESH_43_43");
}
