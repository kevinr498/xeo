#![cfg(feature = "libpq")]
use std::{fs, io::Write, path::PathBuf, time::Duration};
use xeo_compiler::db::{parse_schema, LogicalType, Scalar, Schema};
use xeo_postgres::*;
const SOURCE: &str = include_str!("../../../examples/postgresql_update/billing.xeo");
struct Fixture {
    schema: Schema,
    port: u16,
    db: String,
    role: String,
    ca: PathBuf,
    p: Password,
}
fn env(n: &str) -> String {
    std::env::var(n).expect("isolated UPDATE fixture")
}
impl Fixture {
    fn new() -> Self {
        let port = std::env::var("XEO_PG_UPDATE_PORT")
            .unwrap_or_else(|_| "55433".into())
            .parse()
            .unwrap();
        assert!(matches!(port, 55433 | 55434));
        let mut raw = fs::read(env("XEO_PG_UPDATE_PASSWORD_FILE")).unwrap();
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        let p = Password::new(&raw).unwrap();
        raw.fill(0);
        Self {
            schema: parse_schema(SOURCE).unwrap(),
            port,
            db: env("XEO_PG_TEST_DB"),
            role: env("XEO_PG_UPDATE_ROLE"),
            ca: PathBuf::from(env("XEO_PG_TEST_CA")),
            p,
        }
    }
    fn approval(&self, steps: &[StepSpec<'_>]) -> ApprovedUpdatePlan {
        ApprovedUpdatePlan::new(
            self.port,
            &self.db,
            &self.role,
            &self.ca,
            &self.schema,
            steps,
        )
        .unwrap()
    }
    fn begin(&self, steps: &[StepSpec<'_>]) -> OwnedTransactionPlan {
        begin_update_plan(&self.approval(steps), &self.p).unwrap()
    }
    fn lookup(&self, id: u8) -> Vec<TypedValue> {
        vec![TypedValue::new(
            &self.schema.lookups()[0].parameters()[0].ty,
            Value::Uuid([id; 16]),
        )
        .unwrap()]
    }
    fn revise(&self, id: u8, cents: u64) -> Vec<TypedValue> {
        let p = self
            .schema
            .updates()
            .iter()
            .find(|p| p.name() == "revise_invoice")
            .unwrap()
            .parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
            TypedValue::new(&p[1].ty, Value::U64(cents)).unwrap(),
        ]
    }
    fn number(&self, id: u8, n: u8) -> Vec<TypedValue> {
        let p = self
            .schema
            .updates()
            .iter()
            .find(|p| p.name() == "revise_number")
            .unwrap()
            .parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
            TypedValue::new(&p[1].ty, Value::U8(n)).unwrap(),
        ]
    }
    fn invoice(&self, id: u8) -> Vec<TypedValue> {
        let p = self.schema.inserts()[0].parameters();
        [
            Value::Uuid([id; 16]),
            Value::U64(55),
            Value::U8(1),
            Value::U8(id),
        ]
        .into_iter()
        .zip(p)
        .map(|(v, p)| TypedValue::new(&p.ty, v).unwrap())
        .collect()
    }
}
fn mark(s: &str) {
    println!("{s}");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(3));
}
fn sticky(mut t: OwnedTransactionPlan, f: PlanFailure) {
    assert_eq!(t.rollback_status(), Some(RollbackCertainty::Confirmed));
    assert_eq!(
        t.update_next(&[]),
        Err(PlanError::RollbackOnly {
            failure: f,
            rollback: RollbackCertainty::Confirmed
        })
    );
    assert!(
        matches!(t.commit(),Err(PlanError::RollbackOnly{failure,rollback:RollbackCertainty::Confirmed})if failure==f)
    );
}
#[test]
#[ignore = "isolated exact UPDATE fixture with seed7=42 and UPDATE(cents)"]
fn update_read_own_write_and_visibility() {
    let f = Fixture::new();
    let mut t = f.begin(&[
        StepSpec::Lookup("obtain_invoice"),
        StepSpec::Update("revise_invoice"),
        StepSpec::Lookup("obtain_invoice"),
    ]);
    assert!(matches!(
        t.lookup_next(&f.lookup(7)).unwrap().value(),
        Value::U64(42)
    ));
    t.update_next(&f.revise(7, 84)).unwrap();
    assert!(matches!(
        t.lookup_next(&f.lookup(7)).unwrap().value(),
        Value::U64(84)
    ));
    mark("UPDATE_BEFORE_COMMIT");
    let r = t.commit().unwrap();
    assert_eq!(
        (
            r.completed(),
            r.lookups(),
            r.affected_rows(),
            r.business_inserts(),
            r.updated_rows(),
            r.enqueued()
        ),
        (3, 2, 1, 0, 1, 0)
    );
}
#[test]
#[ignore = "isolated exact UPDATE fixture"]
fn update_missing_pk_rolls_prior_insert_back() {
    let f = Fixture::new();
    let mut t = f.begin(&[
        StepSpec::Insert("add_invoice"),
        StepSpec::Update("revise_invoice"),
    ]);
    t.insert_next(&f.invoice(11)).unwrap();
    let failure = PlanFailure {
        step: 2,
        expected: Some(StepKind::Update),
        attempted: Some(StepKind::Update),
        reason: MixedFailure::UpdateStatement(WriteReason::AffectedRows),
    };
    assert_eq!(
        t.update_next(&f.revise(99, 42)),
        Err(PlanError::Operation {
            failure,
            rollback: RollbackCertainty::Confirmed
        })
    );
    assert_eq!(t.completed(), 1);
    mark("UPDATE_FAILED_HANDLE_OBSERVED");
    sticky(t, failure);
}
#[test]
#[ignore = "isolated exact UPDATE fixture with UPDATE(cents,number) grant union and unique seed numbers7/8"]
fn update_second_unique_failure_rolls_back_first() {
    let f = Fixture::new();
    let mut t = f.begin(&[
        StepSpec::Update("revise_invoice"),
        StepSpec::Update("revise_number"),
        StepSpec::Lookup("obtain_invoice"),
    ]);
    t.update_next(&f.revise(7, 999)).unwrap();
    let failure = PlanFailure {
        step: 2,
        expected: Some(StepKind::Update),
        attempted: Some(StepKind::Update),
        reason: MixedFailure::UpdateStatement(WriteReason::Unique),
    };
    assert_eq!(
        t.update_next(&f.number(7, 8)),
        Err(PlanError::Operation {
            failure,
            rollback: RollbackCertainty::Confirmed
        })
    );
    sticky(t, failure);
}
#[test]
#[ignore = "isolated exact UPDATE fixture"]
fn update_wrong_order_type_extra_incomplete() {
    let f = Fixture::new();
    let steps = [
        StepSpec::Lookup("obtain_invoice"),
        StepSpec::Update("revise_invoice"),
    ];
    let mut t = f.begin(&steps);
    let failure = PlanFailure {
        step: 1,
        expected: Some(StepKind::Lookup),
        attempted: Some(StepKind::Update),
        reason: MixedFailure::OutOfOrder,
    };
    assert_eq!(
        t.update_next(&f.revise(7, 99)),
        Err(PlanError::Operation {
            failure,
            rollback: RollbackCertainty::Confirmed
        })
    );
    sticky(t, failure);
    let mut t = f.begin(&steps);
    t.lookup_next(&f.lookup(7)).unwrap();
    let mut args = f.revise(7, 999);
    args[0] = TypedValue::new(
        &LogicalType {
            nominal: None,
            scalar: Scalar::Uuid,
        },
        Value::Uuid([7; 16]),
    )
    .unwrap();
    let failure = PlanFailure {
        step: 2,
        expected: Some(StepKind::Update),
        attempted: Some(StepKind::Update),
        reason: MixedFailure::UpdateBinding(Error::ParameterType),
    };
    assert_eq!(
        t.update_next(&args),
        Err(PlanError::Operation {
            failure,
            rollback: RollbackCertainty::Confirmed
        })
    );
    sticky(t, failure);
    let mut t = f.begin(&steps);
    t.lookup_next(&f.lookup(7)).unwrap();
    t.update_next(&f.revise(7, 999)).unwrap();
    let failure = PlanFailure {
        step: 3,
        expected: None,
        attempted: Some(StepKind::Update),
        reason: MixedFailure::OutOfOrder,
    };
    assert_eq!(
        t.update_next(&f.revise(7, 999)),
        Err(PlanError::Operation {
            failure,
            rollback: RollbackCertainty::Confirmed
        })
    );
    sticky(t, failure);
    let mut t = f.begin(&[
        StepSpec::Update("revise_invoice"),
        StepSpec::Lookup("obtain_invoice"),
    ]);
    t.update_next(&f.revise(7, 999)).unwrap();
    assert!(matches!(
        t.commit(),
        Err(PlanError::Incomplete {
            completed: 1,
            expected: 2,
            rollback: RollbackCertainty::Confirmed
        })
    ));
}
#[test]
#[ignore = "isolated exact UPDATE fixture with admin drift or excess/missing privileges"]
fn update_catalog_or_role_denied_before_work() {
    let f = Fixture::new();
    let a = f.approval(&[
        StepSpec::Lookup("obtain_invoice"),
        StepSpec::Update("revise_invoice"),
    ]);
    assert!(matches!(
        begin_update_plan(&a, &f.p),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
#[test]
#[ignore = "isolated UPDATE fixture: independent admin modifies seed7 after actual Serializable read"]
fn update_serializable_conflict() {
    let f = Fixture::new();
    let mut t = f.begin(&[
        StepSpec::Lookup("obtain_invoice"),
        StepSpec::Update("revise_invoice"),
    ]);
    t.lookup_next(&f.lookup(7)).unwrap();
    mark("UPDATE_BEFORE_CONFLICT");
    let failure = PlanFailure {
        step: 2,
        expected: Some(StepKind::Update),
        attempted: Some(StepKind::Update),
        reason: MixedFailure::SerializationFailure,
    };
    assert_eq!(
        t.update_next(&f.revise(7, 999)),
        Err(PlanError::Operation {
            failure,
            rollback: RollbackCertainty::Confirmed
        })
    );
    sticky(t, failure);
}
#[test]
#[ignore = "isolated UPDATE role has narrow UPDATE grants; ordinary app approval must refuse"]
fn update_role_cannot_use_ordinary_plan() {
    let f = Fixture::new();
    let plain = parse_schema(SOURCE.split("update revise_invoice").next().unwrap()).unwrap();
    let a = ApprovedTransactionPlan::new(
        f.port,
        &f.db,
        &f.role,
        &f.ca,
        &plain,
        &[
            StepSpec::Lookup("obtain_invoice"),
            StepSpec::Insert("add_invoice"),
        ],
    )
    .unwrap();
    assert!(matches!(
        begin_transaction_plan(&a, &f.p),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
