#![cfg(feature = "libpq")]
use std::{fs, path::PathBuf};
use xeo_compiler::db::parse_schema;
use xeo_postgres::{read, ApprovedLoopback, Error, Password, TypedValue, Value};

#[test]
#[ignore = "requires explicitly provisioned isolated PostgreSQL TLS fixture; never run against production"]
fn verified_tls_bound_read_and_fail_closed() {
    let env = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("missing fixture configuration: {name}"))
    };
    let db = env("XEO_PG_TEST_DB");
    let ca = PathBuf::from(env("XEO_PG_TEST_CA"));
    let wrong_ca = PathBuf::from(env("XEO_PG_TEST_WRONG_CA"));
    let mut secret = fs::read(env("XEO_PG_TEST_PASSWORD_FILE")).expect("fixture secret file");
    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    let password = Password::new(&secret).expect("fixture secret format");
    secret.fill(0);
    let approved = ApprovedLoopback::new(55433, &db, "xeo_test_reader", &ca).unwrap();
    let wrong = ApprovedLoopback::new(55433, &db, "xeo_test_reader", &wrong_ca).unwrap();
    let schema = parse_schema(include_str!(
        "../../../examples/postgresql_queries/billing.xeo"
    ))
    .unwrap();
    let query = |name: &str| schema.queries().iter().find(|q| q.name == name).unwrap();
    let text = "x'; DROP TABLE customers; --";
    let param = TypedValue::new(
        &query("customer_by_email").parameters[0].ty,
        Value::Text(text.into()),
    )
    .unwrap();
    let rows = read(&approved, &password, &schema, "customer_by_email", &[param])
        .expect("verified TLS bound query");
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0][0].value(),Some(Value::Uuid(u)) if *u==[0x11;16]));
    assert!(matches!(rows[0][1].value(),Some(Value::Text(s)) if s==text));
    assert!(rows[0][2].value().is_none());
    let attack = TypedValue::new(
        &query("customer_by_email").parameters[0].ty,
        Value::Text("' OR true --".into()),
    )
    .unwrap();
    assert!(read(
        &approved,
        &password,
        &schema,
        "customer_by_email",
        &[attack]
    )
    .unwrap()
    .is_empty());
    let qs = query("customer_invoices");
    let id = TypedValue::new(&qs.parameters[0].ty, Value::Uuid([0x11; 16])).unwrap();
    let max = TypedValue::new(&qs.parameters[1].ty, Value::U64(u64::MAX)).unwrap();
    let rows = read(
        &approved,
        &password,
        &schema,
        "customer_invoices",
        &[id, max],
    )
    .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0][1].value(), Some(Value::U8(255))));
    assert!(matches!(rows[0][2].value(), Some(Value::U64(u64::MAX))));
    let wrong_id = TypedValue::new(
        &query("invoice_by_id").parameters[0].ty,
        Value::Uuid([0x11; 16]),
    )
    .unwrap();
    let max = TypedValue::new(&qs.parameters[1].ty, Value::U64(u64::MAX)).unwrap();
    assert!(matches!(
        read(
            &approved,
            &password,
            &schema,
            "customer_invoices",
            &[wrong_id, max]
        ),
        Err(Error::ParameterType)
    ));
    assert!(matches!(
        read(&approved, &password, &schema, "unknown", &[]),
        Err(Error::UnknownQuery)
    ));
    assert!(matches!(
        read(&wrong, &password, &schema, "customer_list", &[]),
        Err(Error::Connect)
    ));
    let bad_password = Password::new(b"wrong fixture password").unwrap();
    assert!(matches!(
        read(&approved, &bad_password, &schema, "customer_list", &[]),
        Err(Error::Connect)
    ));
    for (schema_source,expected) in [
        ("import std.db @table(\"customers\") model C{@primary id:UUID note:String} query q(){SELECT note FROM C}",Error::Decode),
        ("import std.db @table(\"customers\") model C{@primary id:Int} query q(){SELECT id FROM C}",Error::Decode),
        ("import std.db @table(\"customers\") model C{@primary id:UUID absent:String} query q(){SELECT absent FROM C}",Error::Query),
    ] {
        let drift=parse_schema(schema_source).unwrap();
        assert!(matches!(read(&approved,&password,&drift,"q",&[]),Err(e) if e==expected));
    }
    let drift=parse_schema("import std.db @table(\"drift_rows\") model D{@primary id:Int32 n:Int16} query q(key:Int32){SELECT id FROM D WHERE id = :key}").unwrap();
    let key = TypedValue::new(&drift.queries()[0].parameters[0].ty, Value::I32(1)).unwrap();
    assert!(matches!(
        read(&approved, &password, &drift, "q", &[key]),
        Err(Error::Decode)
    ));
    let drift=parse_schema("import std.db @table(\"drift_rows\") model D{@primary id:Int32 n:UInt8} query q(){SELECT n FROM D}").unwrap();
    assert!(matches!(
        read(&approved, &password, &drift, "q", &[]),
        Err(Error::Decode)
    ));
    assert!(matches!(
        read(&approved, &password, &schema, "customer_by_email", &[]),
        Err(Error::ParameterCount)
    ));
    // This isolated test process owns its environment. No library code mutates it.
    std::env::set_var("PGHOST", "example.invalid");
    assert!(matches!(
        read(&approved, &password, &schema, "customer_list", &[]),
        Err(Error::Configuration)
    ));
    std::env::remove_var("PGHOST");
    // Query/decoder errors have returned only after rollback and owned
    // connection disposal. Another independent transaction remains usable.
    assert!(!read(&approved, &password, &schema, "customer_list", &[])
        .unwrap()
        .is_empty());
}

#[test]
#[ignore = "requires separate explicit fixture run with xeo_test_reader temporarily elevated CREATEDB"]
fn elevated_role_is_rejected_inside_transaction() {
    let env = |name: &str| {
        std::env::var(name).unwrap_or_else(|_| panic!("missing fixture configuration: {name}"))
    };
    let db = env("XEO_PG_TEST_DB");
    let ca = PathBuf::from(env("XEO_PG_TEST_CA"));
    let mut secret = fs::read(env("XEO_PG_TEST_PASSWORD_FILE")).expect("fixture secret file");
    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    let password = Password::new(&secret).expect("fixture secret format");
    secret.fill(0);
    let approved = ApprovedLoopback::new(55433, &db, "xeo_test_reader", &ca).unwrap();
    let schema = parse_schema(include_str!(
        "../../../examples/postgresql_queries/billing.xeo"
    ))
    .unwrap();
    assert!(matches!(
        read(&approved, &password, &schema, "customer_list", &[]),
        Err(Error::Begin)
    ));
}
