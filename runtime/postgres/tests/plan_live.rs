#![cfg(feature = "libpq")]
use std::{fs, io::Write, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::{
    begin_transaction_plan, ApprovedTransactionPlan, Error, MixedFailure as M,
    OwnedTransactionPlan, Password, PlanError as E, PlanFailure as F, RollbackCertainty as R,
    StepKind as K, StepSpec as S, TypedValue, Value,
};
const STEPS: [S<'static>; 5] = [
    S::Lookup("obtain_rate"),
    S::Insert("add_invoice"),
    S::Lookup("obtain_invoice"),
    S::Insert("add_journal"),
    S::Lookup("obtain_journal"),
];
fn fixture_with(steps: &[S<'_>]) -> (Schema, ApprovedTransactionPlan, Password) {
    let env = |n: &str| std::env::var(n).expect("isolated test configuration");
    let s = parse_schema(include_str!(
        "../../../examples/postgresql_transaction_plan/ledger.xeo"
    ))
    .unwrap();
    let approval = ApprovedTransactionPlan::new(
        55433,
        &env("XEO_PG_TEST_DB"),
        "xeo_test_writer",
        &PathBuf::from(env("XEO_PG_TEST_CA")),
        &s,
        steps,
    )
    .unwrap();
    let mut secret = fs::read(env("XEO_PG_TEST_WRITER_PASSWORD_FILE")).unwrap();
    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    let pass = Password::new(&secret).unwrap();
    secret.fill(0);
    (s, approval, pass)
}
fn fixture() -> (Schema, ApprovedTransactionPlan, Password) {
    fixture_with(&STEPS)
}
fn lookup(s: &Schema, name: &str, id: u8) -> Vec<TypedValue> {
    let plan = s.lookups().iter().find(|p| p.name() == name).unwrap();
    vec![TypedValue::new(&plan.parameters()[0].ty, Value::Uuid([id; 16])).unwrap()]
}
fn insert(s: &Schema, name: &str, id: u8, reference: u8, cents: u64) -> Vec<TypedValue> {
    let p = s
        .inserts()
        .iter()
        .find(|p| p.name() == name)
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([reference; 16])).unwrap(),
        TypedValue::new(&p[2].ty, Value::U64(cents)).unwrap(),
    ]
}
fn cents(v: TypedValue) -> u64 {
    assert_eq!(v.logical_type().name(), "Cents");
    match v.value() {
        Value::U64(n) => *n,
        _ => panic!("wrong typed projection"),
    }
}
fn first(s: &Schema, t: &mut OwnedTransactionPlan, id: u8) {
    let rate = cents(t.lookup_next(&lookup(s, "obtain_rate", 7)).unwrap());
    assert_eq!(rate, 42);
    t.insert_next(&insert(
        s,
        "add_invoice",
        id,
        7,
        rate.checked_mul(2).unwrap(),
    ))
    .unwrap();
}
fn four(s: &Schema, t: &mut OwnedTransactionPlan, id: u8, journal: u8) {
    first(s, t, id);
    let val = cents(t.lookup_next(&lookup(s, "obtain_invoice", id)).unwrap());
    assert_eq!(val, 84);
    t.insert_next(&insert(
        s,
        "add_journal",
        journal,
        id,
        val.checked_mul(2).unwrap(),
    ))
    .unwrap();
}
fn all(s: &Schema, t: &mut OwnedTransactionPlan, id: u8, journal: u8) {
    four(s, t, id, journal);
    assert_eq!(
        cents(
            t.lookup_next(&lookup(s, "obtain_journal", journal))
                .unwrap()
        ),
        168
    );
}
fn sticky(mut t: OwnedTransactionPlan, failure: F, completed: usize) {
    assert_eq!(t.completed(), completed);
    assert_eq!(t.rollback_status(), Some(R::Confirmed));
    let expected = E::RollbackOnly {
        failure,
        rollback: R::Confirmed,
    };
    assert!(matches!(t.lookup_next(&[]),Err(e) if e==expected));
    assert_eq!(t.insert_next(&[]), Err(expected));
    assert!(matches!(t.commit(),Err(e) if e==expected));
}
fn pause(marker: &str) {
    println!("{marker}");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
}
#[test]
#[ignore = "isolated TLS transaction plan fixture"]
fn plan_success() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    all(&s, &mut t, 11, 12);
    assert_eq!(t.completed(), 5);
    pause("PLAN_BEFORE_COMMIT");
    let r = t.commit().unwrap();
    assert_eq!((r.completed(), r.lookups(), r.affected_rows()), (5, 3, 2));
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_late_wrong_nominal() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    four(&s, &mut t, 21, 22);
    let failure = F {
        step: 5,
        expected: Some(K::Lookup),
        attempted: Some(K::Lookup),
        reason: M::LookupBinding(Error::ParameterType),
    };
    assert!(
        matches!(t.lookup_next(&lookup(&s,"obtain_invoice",21)),Err(E::Operation{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    pause("PLAN_FAILED_HANDLE_OBSERVED");
    sticky(t, failure, 4);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_late_missing() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    four(&s, &mut t, 23, 24);
    let failure = F {
        step: 5,
        expected: Some(K::Lookup),
        attempted: Some(K::Lookup),
        reason: M::RequiredRowMissing,
    };
    assert!(
        matches!(t.lookup_next(&lookup(&s,"obtain_journal",99)),Err(E::Operation{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    sticky(t, failure, 4);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_extra() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    all(&s, &mut t, 25, 26);
    let failure = F {
        step: 6,
        expected: None,
        attempted: Some(K::Insert),
        reason: M::OutOfOrder,
    };
    assert_eq!(
        t.insert_next(&[]),
        Err(E::Operation {
            failure,
            rollback: R::Confirmed
        })
    );
    sticky(t, failure, 5);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_wrong_kind() {
    let (_, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    let failure = F {
        step: 1,
        expected: Some(K::Lookup),
        attempted: Some(K::Insert),
        reason: M::OutOfOrder,
    };
    assert_eq!(
        t.insert_next(&[]),
        Err(E::Operation {
            failure,
            rollback: R::Confirmed
        })
    );
    sticky(t, failure, 0);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_explicit_rollback() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    all(&s, &mut t, 27, 28);
    assert!(t.rollback().unwrap().confirmed());
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_drop() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    all(&s, &mut t, 29, 30);
    drop(t);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_incomplete() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    first(&s, &mut t, 31);
    assert!(matches!(
        t.commit(),
        Err(E::Incomplete {
            completed: 2,
            expected: 5,
            rollback: R::Confirmed
        })
    ));
}
#[test]
#[ignore = "isolated TLS fixture"]
fn plan_repeat_maximum() {
    let mut steps = vec![S::Lookup("obtain_rate"); 15];
    steps.push(S::Insert("add_invoice"));
    let (s, a, p) = fixture_with(&steps);
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    assert_eq!(t.len(), 16);
    for _ in 0..15 {
        assert_eq!(
            cents(t.lookup_next(&lookup(&s, "obtain_rate", 7)).unwrap()),
            42
        )
    }
    t.insert_next(&insert(&s, "add_invoice", 33, 7, 84))
        .unwrap();
    let r = t.commit().unwrap();
    assert_eq!((r.completed(), r.lookups(), r.affected_rows()), (16, 15, 1));
}
#[test]
#[ignore = "coordinated isolated SSI fixture"]
fn plan_serializable_conflict() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    t.lookup_next(&lookup(&s, "obtain_rate", 7)).unwrap();
    pause("PLAN_LOOKUP_OBSERVED");
    match t.insert_next(&insert(&s, "add_invoice", 41, 7, 84)) {
        Err(E::Operation {
            failure: f,
            rollback: R::Confirmed,
        }) if f
            == F {
                step: 2,
                expected: Some(K::Insert),
                attempted: Some(K::Insert),
                reason: M::SerializationFailure,
            } =>
        {
            println!("PLAN_SERIALIZATION_STATEMENT_CONFIRMED");
            sticky(t, f, 1)
        }
        Ok(()) => {
            assert_eq!(
                cents(t.lookup_next(&lookup(&s, "obtain_invoice", 41)).unwrap()),
                84
            );
            t.insert_next(&insert(&s, "add_journal", 42, 41, 168))
                .unwrap();
            assert_eq!(
                cents(t.lookup_next(&lookup(&s, "obtain_journal", 42)).unwrap()),
                168
            );
            assert!(matches!(t.commit(), Err(E::CommitUnknown)));
            println!("PLAN_COMMIT_UNKNOWN")
        }
        other => panic!("unexpected SSI outcome {other:?}"),
    }
}
#[test]
#[ignore = "coordinated isolated COMMIT termination fixture"]
fn plan_commit_disconnect() {
    let (s, a, p) = fixture();
    let mut t = begin_transaction_plan(&a, &p).unwrap();
    all(&s, &mut t, 43, 44);
    assert!(matches!(t.commit(), Err(E::CommitUnknown)));
}
