#![cfg(feature = "libpq")]
use std::{fs, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::*;
const SCHEMA: &str = r#"import std.db
@table("app_rows") model AppRow {@primary id:Int32 value:UInt8}
query list_rows(){SELECT id,value FROM AppRow}
lookup get_row(id:Int32){SELECT value FROM AppRow WHERE id=:id}
insert first_row(id:Int32,value:UInt8){INSERT INTO AppRow(id,value) VALUES(:id,:value)}
insert second_row(id:Int32,value:UInt8){INSERT INTO AppRow(id,value) VALUES(:id,:value)}
"#;
struct Fixture {
    schema: Schema,
    port: u16,
    db: String,
    role: String,
    ca: PathBuf,
    password: Password,
}
impl Fixture {
    fn new() -> Self {
        let env = |n: &str| std::env::var(n).expect("isolated app role fixture");
        let mut raw = fs::read(env("XEO_PG_APP_PASSWORD_FILE")).unwrap();
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        let password = Password::new(&raw).unwrap();
        raw.fill(0);
        let port = std::env::var("XEO_PG_APP_PORT")
            .unwrap_or_else(|_| "55433".into())
            .parse::<u16>()
            .unwrap();
        assert!(matches!(port, 55433 | 55434), "isolated test port only");
        Self {
            port,
            schema: parse_schema(SCHEMA).unwrap(),
            db: env("XEO_PG_TEST_DB"),
            role: env("XEO_PG_APP_ROLE"),
            ca: PathBuf::from(env("XEO_PG_TEST_CA")),
            password,
        }
    }
    fn read_approval(&self) -> ApprovedLoopback {
        ApprovedLoopback::new(self.port, &self.db, &self.role, &self.ca).unwrap()
    }
    fn pair(&self) -> ApprovedWritePair {
        ApprovedWritePair::new(
            self.port,
            &self.db,
            &self.role,
            &self.ca,
            &self.schema,
            "first_row",
            "second_row",
        )
        .unwrap()
    }
    fn mixed(&self) -> ApprovedReadInsert {
        ApprovedReadInsert::new(
            self.port,
            &self.db,
            &self.role,
            &self.ca,
            &self.schema,
            "get_row",
            "first_row",
        )
        .unwrap()
    }
    fn plan(&self) -> ApprovedTransactionPlan {
        ApprovedTransactionPlan::new(
            self.port,
            &self.db,
            &self.role,
            &self.ca,
            &self.schema,
            &[
                StepSpec::Lookup("get_row"),
                StepSpec::Insert("first_row"),
                StepSpec::Lookup("get_row"),
            ],
        )
        .unwrap()
    }
    fn lookup(&self, id: i32) -> Vec<TypedValue> {
        vec![TypedValue::new(&self.schema.lookups()[0].parameters()[0].ty, Value::I32(id)).unwrap()]
    }
    fn insert(&self, id: i32) -> Vec<TypedValue> {
        let p = self.schema.inserts()[0].parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::I32(id)).unwrap(),
            TypedValue::new(&p[1].ty, Value::U8(7)).unwrap(),
        ]
    }
}
#[test]
#[ignore = "isolated app_rows fixture, restricted role with SELECT and INSERT"]
fn application_role_allowed_all_entrypoints() {
    let f = Fixture::new();
    let rows = read(&f.read_approval(), &f.password, &f.schema, "list_rows", &[]).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(matches!(rows[0][0].value(), Some(Value::I32(1))));
    assert_eq!(
        write_pair(&f.pair(), &f.password, &f.insert(100), &f.insert(101))
            .unwrap()
            .affected_rows(),
        [1, 1]
    );
    let mut w = begin_write(&f.pair(), &f.password).unwrap();
    w.insert_next(&f.insert(102)).unwrap();
    assert!(w.rollback().unwrap().confirmed());
    let mut m = begin_read_insert(&f.mixed(), &f.password).unwrap();
    assert!(matches!(
        m.lookup_required(&f.lookup(1)).unwrap().value(),
        Value::U8(42)
    ));
    m.insert_next(&f.insert(103)).unwrap();
    assert!(m.rollback().unwrap().confirmed());
    let mut p = begin_transaction_plan(&f.plan(), &f.password).unwrap();
    assert!(matches!(
        p.lookup_next(&f.lookup(1)).unwrap().value(),
        Value::U8(42)
    ));
    p.insert_next(&f.insert(104)).unwrap();
    assert!(matches!(
        p.lookup_next(&f.lookup(104)).unwrap().value(),
        Value::U8(7)
    ));
    assert!(p.rollback().unwrap().confirmed());
}
#[test]
#[ignore = "isolated app_rows fixture with deliberately overprivileged role"]
fn application_role_denied_all_entrypoints() {
    let f = Fixture::new();
    assert!(matches!(
        read(&f.read_approval(), &f.password, &f.schema, "list_rows", &[]),
        Err(Error::Begin)
    ));
    assert!(matches!(
        write_pair(&f.pair(), &f.password, &f.insert(110), &f.insert(111)),
        Err(WriteError::Begin)
    ));
    assert!(matches!(
        begin_write(&f.pair(), &f.password),
        Err(TransactionError::Begin {
            cleanup_confirmed: true
        })
    ));
    assert!(matches!(
        begin_read_insert(&f.mixed(), &f.password),
        Err(MixedError::Begin {
            cleanup_confirmed: true
        })
    ));
    assert!(matches!(
        begin_transaction_plan(&f.plan(), &f.password),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
