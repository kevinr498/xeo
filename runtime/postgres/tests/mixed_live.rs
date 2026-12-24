#![cfg(feature = "libpq")]
use std::{fs, io::Write, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::{
    begin_read_insert, ApprovedReadInsert, Error, MixedError as E, MixedFailure as F, Password,
    ReadInsertTransaction, RollbackCertainty as R, TypedValue, Value, WriteReason,
};
fn fixture() -> (Schema, ApprovedReadInsert, Password) {
    let env = |n: &str| std::env::var(n).expect("isolated test configuration");
    let s = parse_schema(include_str!(
        "../../../examples/postgresql_mixed_transaction/rates.xeo"
    ))
    .unwrap();
    let approval = ApprovedReadInsert::new(
        55433,
        &env("XEO_PG_TEST_DB"),
        "xeo_test_writer",
        &PathBuf::from(env("XEO_PG_TEST_CA")),
        &s,
        "obtain_rate",
        "add_invoice",
    )
    .unwrap();
    let mut secret = fs::read(env("XEO_PG_TEST_WRITER_PASSWORD_FILE")).unwrap();
    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    let password = Password::new(&secret).unwrap();
    secret.fill(0);
    (s, approval, password)
}
fn rate(s: &Schema, id: u8) -> Vec<TypedValue> {
    vec![TypedValue::new(&s.lookups()[0].parameters()[0].ty, Value::Uuid([id; 16])).unwrap()]
}
fn invoice(s: &Schema, id: u8, cents: u64) -> Vec<TypedValue> {
    let p = s.inserts()[0].parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid([id; 16])).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([7; 16])).unwrap(),
        TypedValue::new(&p[2].ty, Value::U64(cents)).unwrap(),
    ]
}
fn sticky(mut tx: ReadInsertTransaction, f: F, completed: usize) {
    assert_eq!(tx.completed(), completed);
    assert_eq!(tx.rollback_status(), Some(R::Confirmed));
    assert_eq!(
        tx.insert_next(&[]),
        Err(E::RollbackOnly {
            failure: f,
            rollback: R::Confirmed
        })
    );
    assert!(
        matches!(tx.commit(),Err(E::RollbackOnly{failure,rollback:R::Confirmed}) if failure==f)
    );
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_success() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    let v = t.lookup_required(&rate(&s, 7)).unwrap();
    assert_eq!(v.logical_type().name(), "Cents");
    let Value::U64(c) = v.value() else {
        panic!("wrong type")
    };
    assert_eq!(*c, 42);
    t.insert_next(&invoice(&s, 11, c.checked_mul(2).unwrap()))
        .unwrap();
    assert_eq!(t.commit().unwrap().affected_rows(), 1);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_missing() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    assert!(matches!(
        t.lookup_required(&rate(&s, 8)),
        Err(E::Operation {
            failure: F::RequiredRowMissing,
            rollback: R::Confirmed
        })
    ));
    sticky(t, F::RequiredRowMissing, 0);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_wrong_nominal() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    let mut vals = invoice(&s, 12, 42);
    vals[0] = rate(&s, 7).pop().unwrap();
    let failure = F::InsertBinding(Error::ParameterType);
    assert_eq!(
        t.insert_next(&vals),
        Err(E::Operation {
            failure,
            rollback: R::Confirmed
        })
    );
    sticky(t, failure, 1);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_out_of_order() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    assert_eq!(
        t.insert_next(&invoice(&s, 13, 42)),
        Err(E::Operation {
            failure: F::OutOfOrder,
            rollback: R::Confirmed
        })
    );
    sticky(t, F::OutOfOrder, 0);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_incomplete() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    assert!(matches!(
        t.commit(),
        Err(E::Incomplete {
            completed: 1,
            rollback: R::Confirmed
        })
    ));
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_rollback() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    t.insert_next(&invoice(&s, 14, 42)).unwrap();
    assert!(t.rollback().unwrap().confirmed());
}
#[test]
#[ignore = "isolated TLS fixture with duplicate invoice 11"]
fn mixed_insert_failure() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    let failure = F::InsertStatement(WriteReason::Unique);
    assert_eq!(
        t.insert_next(&invoice(&s, 11, 42)),
        Err(E::Operation {
            failure,
            rollback: R::Confirmed
        })
    );
    sticky(t, failure, 1);
}
#[test]
#[ignore = "coordinated isolated real SSI fixture"]
fn mixed_serializable_conflict() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    println!("MIXED_LOOKUP_OBSERVED");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    match t.insert_next(&invoice(&s, 19, 42)) {
        Err(E::Operation {
            failure: F::SerializationFailure,
            rollback: R::Confirmed,
        }) => {
            println!("MIXED_SERIALIZATION_STATEMENT_CONFIRMED");
            sticky(t, F::SerializationFailure, 1)
        }
        Ok(()) => {
            assert!(matches!(t.commit(), Err(E::CommitUnknown)));
            println!("MIXED_COMMIT_UNKNOWN");
        }
        other => panic!("unexpected SSI outcome {other:?}"),
    }
}
#[test]
#[ignore = "coordinated isolated controlled commit termination fixture"]
fn mixed_commit_disconnect() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    t.insert_next(&invoice(&s, 20, 42)).unwrap();
    assert!(matches!(t.commit(), Err(E::CommitUnknown)));
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_duplicate_lookup() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    assert!(matches!(
        t.lookup_required(&rate(&s, 7)),
        Err(E::Operation {
            failure: F::OutOfOrder,
            rollback: R::Confirmed
        })
    ));
    sticky(t, F::OutOfOrder, 1);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_extra_insert() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    t.insert_next(&invoice(&s, 15, 42)).unwrap();
    assert_eq!(
        t.insert_next(&invoice(&s, 16, 42)),
        Err(E::Operation {
            failure: F::OutOfOrder,
            rollback: R::Confirmed
        })
    );
    sticky(t, F::OutOfOrder, 2);
}

#[test]
#[ignore = "isolated observer fixture"]
fn mixed_failed_handle_releases_connection() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    assert!(matches!(
        t.lookup_required(&rate(&s, 8)),
        Err(E::Operation {
            failure: F::RequiredRowMissing,
            rollback: R::Confirmed
        })
    ));
    assert_eq!(t.rollback_status(), Some(R::Confirmed));
    println!("MIXED_FAILED_HANDLE_OBSERVED");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    sticky(t, F::RequiredRowMissing, 0);
}

#[test]
#[ignore = "isolated TLS fixture with SELECT rates revoked"]
fn mixed_lookup_permission_denied() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    let failure = F::LookupResult(Error::Query);
    assert!(
        matches!(t.lookup_required(&rate(&s,7)),Err(E::Operation{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    sticky(t, failure, 0);
}
#[test]
#[ignore = "isolated TLS fixture with rates.cents physical BIGINT instead of expected NUMERIC"]
fn mixed_projection_oid_drift() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    let failure = F::LookupResult(Error::Decode);
    assert!(
        matches!(t.lookup_required(&rate(&s,7)),Err(E::Operation{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    sticky(t, failure, 0);
}
#[test]
#[ignore = "isolated TLS fixture"]
fn mixed_lookup_invalid_nominal_and_count() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    let failure = F::LookupBinding(Error::ParameterCount);
    assert!(
        matches!(t.lookup_required(&[]),Err(E::Operation{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    sticky(t, failure, 0);
    let mut t = begin_read_insert(&a, &p).unwrap();
    let failure = F::LookupBinding(Error::ParameterType);
    let wrong = invoice(&s, 21, 42).remove(0);
    assert!(
        matches!(t.lookup_required(&[wrong]),Err(E::Operation{failure:f,rollback:R::Confirmed}) if f==failure)
    );
    sticky(t, failure, 0);
}
#[test]
#[ignore = "isolated TLS fixture with INSERT invoices revoked"]
fn mixed_insert_permission_denied() {
    let (s, a, p) = fixture();
    let mut t = begin_read_insert(&a, &p).unwrap();
    t.lookup_required(&rate(&s, 7)).unwrap();
    let failure = F::InsertStatement(WriteReason::PermissionDenied);
    assert_eq!(
        t.insert_next(&invoice(&s, 22, 42)),
        Err(E::Operation {
            failure,
            rollback: R::Confirmed
        })
    );
    sticky(t, failure, 1);
}
