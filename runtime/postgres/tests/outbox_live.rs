#![cfg(feature = "libpq")]
use std::{fs, io::Write, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::*;
const SOURCE: &str = include_str!("../../../examples/postgresql_outbox/billing.xeo");
const PAYLOAD: &str = "invoice x'; DROP TABLE invoices; --";
struct Fixture {
    schema: Schema,
    port: u16,
    db: String,
    role: String,
    ca: PathBuf,
    p: Password,
}
impl Fixture {
    fn new() -> Self {
        let env = |n: &str| std::env::var(n).expect("isolated outbox fixture");
        let mut secret = fs::read(env("XEO_PG_OUTBOX_PASSWORD_FILE")).unwrap();
        while matches!(secret.last(), Some(b'\r' | b'\n')) {
            secret.pop();
        }
        let p = Password::new(&secret).unwrap();
        secret.fill(0);
        let port = std::env::var("XEO_PG_OUTBOX_PORT")
            .unwrap_or_else(|_| "55433".into())
            .parse()
            .unwrap();
        assert!(matches!(port, 55433 | 55434));
        Self {
            schema: parse_schema(SOURCE).unwrap(),
            port,
            db: env("XEO_PG_TEST_DB"),
            role: env("XEO_PG_OUTBOX_ROLE"),
            ca: PathBuf::from(env("XEO_PG_TEST_CA")),
            p,
        }
    }
    fn plan(&self) -> ApprovedTransactionPlan {
        ApprovedTransactionPlan::new(
            self.port,
            &self.db,
            &self.role,
            &self.ca,
            &self.schema,
            &[
                StepSpec::Insert("add_invoice"),
                StepSpec::Enqueue("publish_invoice"),
            ],
        )
        .unwrap()
    }
    fn begin(&self) -> OwnedTransactionPlan {
        begin_transaction_plan(&self.plan(), &self.p).unwrap()
    }
    fn invoice(&self, id: u8) -> Vec<TypedValue> {
        let p = self.schema.inserts()[0].parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
            TypedValue::new(&p[1].ty, Value::U64(84)).unwrap(),
        ]
    }
    fn event(&self, id: u8, key: u8) -> Vec<TypedValue> {
        let p = self.schema.enqueues()[0].parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
            TypedValue::new(&p[1].ty, Value::Uuid([key; 16])).unwrap(),
            TypedValue::new(&p[2].ty, Value::Text("invoice.created".into())).unwrap(),
            TypedValue::new(&p[3].ty, Value::Text(PAYLOAD.into())).unwrap(),
        ]
    }
}
fn pause(s: &str) {
    println!("{s}");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
}
fn complete(f: &Fixture, t: &mut OwnedTransactionPlan, invoice: u8, id: u8, key: u8) {
    t.insert_next(&f.invoice(invoice)).unwrap();
    t.enqueue_next(&f.event(id, key)).unwrap();
}
fn sticky(
    t: OwnedTransactionPlan,
    reason: MixedFailure,
    step: usize,
    expected: Option<StepKind>,
    attempted: Option<StepKind>,
) {
    let failure = PlanFailure {
        step,
        expected,
        attempted,
        reason,
    };
    assert_eq!(t.rollback_status(), Some(RollbackCertainty::Confirmed));
    assert!(
        matches!(t.commit(),Err(PlanError::RollbackOnly{failure:actual,rollback:RollbackCertainty::Confirmed}) if actual==failure)
    );
}
#[test]
#[ignore = "isolated outbox database, exact compiler DDL and grants"]
fn outbox_commit_and_visibility() {
    let f = Fixture::new();
    let mut t = f.begin();
    complete(&f, &mut t, 11, 21, 31);
    pause("OUTBOX_BEFORE_COMMIT");
    let r = t.commit().unwrap();
    assert_eq!(
        (
            r.completed(),
            r.business_inserts(),
            r.enqueued(),
            r.affected_rows(),
            r.lookups()
        ),
        (2, 1, 1, 2, 0)
    );
}
#[test]
#[ignore = "isolated outbox database already committed event21/key31"]
fn outbox_duplicate_id_and_key_roll_back() {
    let f = Fixture::new();
    for (invoice, id, key) in [(12, 21, 32), (13, 22, 31)] {
        let mut t = f.begin();
        t.insert_next(&f.invoice(invoice)).unwrap();
        let failure = PlanFailure {
            step: 2,
            expected: Some(StepKind::Enqueue),
            attempted: Some(StepKind::Enqueue),
            reason: MixedFailure::InsertStatement(WriteReason::Unique),
        };
        assert_eq!(
            t.enqueue_next(&f.event(id, key)),
            Err(PlanError::Operation {
                failure,
                rollback: RollbackCertainty::Confirmed
            })
        );
        assert_eq!(t.completed(), 1);
        pause("OUTBOX_POISON_CONFIRMED");
        assert_eq!(
            t.enqueue_next(&f.event(90, 91)),
            Err(PlanError::RollbackOnly {
                failure,
                rollback: RollbackCertainty::Confirmed
            })
        );
        sticky(t, failure.reason, 2, failure.expected, failure.attempted);
    }
}
#[test]
#[ignore = "isolated outbox database"]
fn outbox_rollback_drop_and_reuse_key() {
    let f = Fixture::new();
    let mut t = f.begin();
    complete(&f, &mut t, 14, 23, 33);
    assert!(t.rollback().unwrap().confirmed());
    let mut t = f.begin();
    complete(&f, &mut t, 15, 24, 33);
    drop(t);
    let mut t = f.begin();
    complete(&f, &mut t, 16, 25, 33);
    assert_eq!(t.commit().unwrap().enqueued(), 1);
}
#[test]
#[ignore = "isolated outbox database"]
fn outbox_wrong_order_nominal_incomplete_and_extra() {
    let f = Fixture::new();
    let mut t = f.begin();
    assert!(matches!(
        t.enqueue_next(&f.event(26, 34)),
        Err(PlanError::Operation {
            failure: PlanFailure {
                step: 1,
                expected: Some(StepKind::Insert),
                attempted: Some(StepKind::Enqueue),
                reason: MixedFailure::OutOfOrder
            },
            rollback: RollbackCertainty::Confirmed
        })
    ));
    sticky(
        t,
        MixedFailure::OutOfOrder,
        1,
        Some(StepKind::Insert),
        Some(StepKind::Enqueue),
    );
    let mut t = f.begin();
    t.insert_next(&f.invoice(17)).unwrap();
    let mut args = f.event(26, 34);
    args.swap(0, 1);
    assert!(matches!(
        t.enqueue_next(&args),
        Err(PlanError::Operation {
            failure: PlanFailure {
                step: 2,
                reason: MixedFailure::InsertBinding(Error::ParameterType),
                ..
            },
            rollback: RollbackCertainty::Confirmed
        })
    ));
    sticky(
        t,
        MixedFailure::InsertBinding(Error::ParameterType),
        2,
        Some(StepKind::Enqueue),
        Some(StepKind::Enqueue),
    );
    let mut t = f.begin();
    t.insert_next(&f.invoice(18)).unwrap();
    assert!(matches!(
        t.commit(),
        Err(PlanError::Incomplete {
            completed: 1,
            expected: 2,
            rollback: RollbackCertainty::Confirmed
        })
    ));
    let mut t = f.begin();
    complete(&f, &mut t, 19, 27, 35);
    assert!(matches!(
        t.enqueue_next(&f.event(28, 36)),
        Err(PlanError::Operation {
            failure: PlanFailure {
                step: 3,
                expected: None,
                attempted: Some(StepKind::Enqueue),
                reason: MixedFailure::OutOfOrder
            },
            rollback: RollbackCertainty::Confirmed
        })
    ));
    sticky(
        t,
        MixedFailure::OutOfOrder,
        3,
        None,
        Some(StepKind::Enqueue),
    );
}
#[test]
#[ignore = "isolated outbox database with admin-induced schema/privilege drift"]
fn outbox_catalog_denied_before_business() {
    let f = Fixture::new();
    assert!(matches!(
        begin_transaction_plan(&f.plan(), &f.p),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
#[test]
#[ignore = "isolated outbox database with otherwise valid generic application grants"]
fn outbox_unmarked_generic_denied() {
    let f = Fixture::new();
    let plain=parse_schema("import std.db type InvoiceId=distinct UUID @table(\"invoices\") model Invoice{@primary id:InvoiceId cents:UInt64} query q(){SELECT cents FROM Invoice} lookup l(id:InvoiceId){SELECT cents FROM Invoice WHERE id=:id} insert i(id:InvoiceId,cents:UInt64){INSERT INTO Invoice(id,cents) VALUES(:id,:cents)}").unwrap();
    let r = ApprovedLoopback::new(f.port, &f.db, &f.role, &f.ca).unwrap();
    assert!(matches!(
        read(&r, &f.p, &plain, "q", &[]),
        Err(Error::Begin)
    ));
    let p = ApprovedTransactionPlan::new(
        f.port,
        &f.db,
        &f.role,
        &f.ca,
        &plain,
        &[StepSpec::Lookup("l"), StepSpec::Insert("i")],
    )
    .unwrap();
    assert!(matches!(
        begin_transaction_plan(&p, &f.p),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
