#![cfg(feature = "libpq")]
use std::{fs, io::Write, path::PathBuf, time::Duration};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::*;
const SOURCE: &str = include_str!("../../../examples/postgresql_version/billing.xeo");
struct Fixture {
    schema: Schema,
    port: u16,
    db: String,
    role: String,
    ca: PathBuf,
    p: Password,
}
fn env(n: &str) -> String {
    std::env::var(n).expect("isolated version fixture")
}
impl Fixture {
    fn new() -> Self {
        let port = std::env::var("XEO_PG_VERSION_PORT")
            .unwrap_or_else(|_| "55433".into())
            .parse()
            .unwrap();
        assert!(matches!(port, 55433 | 55434));
        let mut raw = fs::read(env("XEO_PG_VERSION_PASSWORD_FILE")).unwrap();
        while matches!(raw.last(), Some(b'\n' | b'\r')) {
            raw.pop();
        }
        let p = Password::new(&raw).unwrap();
        raw.fill(0);
        Self {
            schema: parse_schema(SOURCE).unwrap(),
            port,
            db: env("XEO_PG_TEST_DB"),
            role: env("XEO_PG_VERSION_ROLE"),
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
    fn revise(&self, id: u8, version: u64, cents: u64) -> Vec<TypedValue> {
        let p = self
            .schema
            .updates()
            .iter()
            .find(|p| p.name() == "revise_invoice")
            .unwrap()
            .parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
            TypedValue::new(&p[1].ty, Value::U64(version)).unwrap(),
            TypedValue::new(&p[2].ty, Value::U64(cents)).unwrap(),
        ]
    }
    fn audit(&self, id: u8) -> Vec<TypedValue> {
        let p = self.schema.inserts()[0].parameters();
        vec![
            TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
            TypedValue::new(&p[1].ty, Value::Text("version audit".into())).unwrap(),
        ]
    }
}
fn mark(s: &str) {
    println!("{s}");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(3));
}
fn conflict(t: &mut OwnedTransactionPlan, input: &[TypedValue]) {
    assert!(matches!(
        t.update_next(input),
        Err(PlanError::Operation {
            failure: PlanFailure {
                step: 2,
                reason: MixedFailure::VersionConflictOrMissing,
                ..
            },
            rollback: RollbackCertainty::Confirmed
        })
    ));
    assert_eq!(t.rollback_status(), Some(RollbackCertainty::Confirmed));
}
#[test]
#[ignore = "isolated exact version fixture"]
fn version_cas_success() {
    let f = Fixture::new();
    let mut t = f.begin(&[
        StepSpec::Lookup("obtain_version"),
        StepSpec::Update("revise_invoice"),
        StepSpec::Lookup("obtain_version"),
    ]);
    let got = t.lookup_next(&f.lookup(7)).unwrap();
    assert!(matches!(got.value(), Value::U64(0)));
    t.update_next(&f.revise(7, 0, 84)).unwrap();
    assert!(matches!(
        t.lookup_next(&f.lookup(7)).unwrap().value(),
        Value::U64(1)
    ));
    mark("VERSION_BEFORE_COMMIT");
    let r = t.commit().unwrap();
    assert_eq!((r.updated_rows(), r.lookups()), (1, 2));
}
#[test]
#[ignore = "isolated exact version fixture"]
fn version_stale_and_missing_roll_back_prior_insert() {
    let f = Fixture::new();
    for (id, audit) in [(7, 11), (99, 12)] {
        let mut t = f.begin(&[
            StepSpec::Insert("add_audit"),
            StepSpec::Update("revise_invoice"),
        ]);
        t.insert_next(&f.audit(audit)).unwrap();
        conflict(&mut t, &f.revise(id, 0, 123));
        mark("VERSION_CONFLICT_ROLLED_BACK");
        assert!(matches!(
            t.commit(),
            Err(PlanError::RollbackOnly {
                failure: PlanFailure {
                    reason: MixedFailure::VersionConflictOrMissing,
                    ..
                },
                rollback: RollbackCertainty::Confirmed
            })
        ));
    }
}
#[test]
#[ignore = "isolated exact version fixture"]
fn version_max_and_overflow() {
    let f = Fixture::new();
    let steps = [
        StepSpec::Lookup("obtain_version"),
        StepSpec::Update("revise_invoice"),
        StepSpec::Lookup("obtain_version"),
    ];
    let mut t = f.begin(&steps);
    assert!(
        matches!(t.lookup_next(&f.lookup(8)).unwrap().value(), Value::U64(n) if *n==u64::MAX-1)
    );
    t.update_next(&f.revise(8, u64::MAX - 1, 101)).unwrap();
    assert!(matches!(
        t.lookup_next(&f.lookup(8)).unwrap().value(),
        Value::U64(u64::MAX)
    ));
    t.commit().unwrap();
    let mut t = f.begin(&[
        StepSpec::Insert("add_audit"),
        StepSpec::Update("revise_invoice"),
    ]);
    t.insert_next(&f.audit(13)).unwrap();
    assert!(matches!(
        t.update_next(&f.revise(8, u64::MAX, 102)),
        Err(PlanError::Operation {
            failure: PlanFailure {
                step: 2,
                reason: MixedFailure::UpdateStatement(WriteReason::Check),
                ..
            },
            rollback: RollbackCertainty::Confirmed
        })
    ));
    assert!(matches!(t.commit(), Err(PlanError::RollbackOnly { .. })));
}
#[test]
#[ignore = "isolated exact version fixture"]
fn version_serialization_conflict() {
    let f = Fixture::new();
    let mut t = f.begin(&[
        StepSpec::Lookup("obtain_version"),
        StepSpec::Update("revise_invoice"),
    ]);
    let v = t.lookup_next(&f.lookup(9)).unwrap();
    let Value::U64(n) = v.value() else {
        panic!("wrong version type")
    };
    mark("VERSION_SERIALIZATION_AFTER_LOOKUP");
    assert!(matches!(
        t.update_next(&f.revise(9, *n, 123)),
        Err(PlanError::Operation {
            failure: PlanFailure {
                reason: MixedFailure::SerializationFailure,
                ..
            },
            rollback: RollbackCertainty::Confirmed
        })
    ));
    assert!(matches!(t.commit(), Err(PlanError::RollbackOnly { .. })));
}
#[test]
#[ignore = "isolated exact version fixture privilege drift"]
fn version_gate_denies() {
    let f = Fixture::new();
    assert!(matches!(
        begin_update_plan(
            &f.approval(&[
                StepSpec::Lookup("obtain_version"),
                StepSpec::Update("revise_invoice")
            ]),
            &f.p
        ),
        Err(PlanError::Begin {
            cleanup_confirmed: true,
            ..
        })
    ));
}

#[test]
#[ignore = "isolated persisted version marker"]
fn version_unmarked_plan_denied() {
    let f = Fixture::new();
    let schema = parse_schema(&SOURCE.replace("@version version", "version").replace(
        "SET cents=:cents WHERE id=:id AND version=:expected",
        "SET cents=:cents, version=:expected WHERE id=:id",
    ))
    .unwrap();
    assert!(!schema.has_versions());
    let a = ApprovedUpdatePlan::new(
        f.port,
        &f.db,
        &f.role,
        &f.ca,
        &schema,
        &[
            StepSpec::Lookup("obtain_version"),
            StepSpec::Update("revise_invoice"),
        ],
    )
    .unwrap();
    assert!(matches!(
        begin_update_plan(&a, &f.p),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
