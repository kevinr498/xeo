#![cfg(feature = "libpq")]
use std::{fs, path::PathBuf};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::{
    begin_tenant_plan, ApprovedTenantPlan, AuthorizedTenant, MixedFailure as M, Password,
    PlanError as E, PlanFailure as F, RollbackCertainty as R, StepKind as K, StepSpec as S,
    TenantCatalogError as C, TenantTransactionPlan, TypedValue, Value,
};
const STEPS: [S<'static>; 5] = [
    S::Lookup("find_customer"),
    S::Insert("add_customer"),
    S::Lookup("find_customer"),
    S::Insert("add_invoice"),
    S::Lookup("find_invoice"),
];
fn env(n: &str) -> String {
    std::env::var(n).expect("isolated tenant fixture environment")
}
fn uuid(which: &str) -> [u8; 16] {
    let text = env(&format!("XEO_PG_TENANT_{which}_HEX"));
    assert_eq!(text.len(), 32);
    assert!(text
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')));
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()
    }
    out
}
fn fixture(which: &str) -> (Schema, ApprovedTenantPlan, Password, [u8; 16]) {
    fixture_source(
        which,
        include_str!("../../../examples/postgresql_tenant_runtime/billing.xeo"),
    )
}
fn fixture_source(which: &str, source: &str) -> (Schema, ApprovedTenantPlan, Password, [u8; 16]) {
    let s = parse_schema(source).unwrap();
    let uuid = uuid(which);
    let tenant = AuthorizedTenant::new(uuid);
    assert_eq!(
        tenant.role_name(),
        format!("xeo_tenant_{}", env(&format!("XEO_PG_TENANT_{which}_HEX")))
    );
    let port = std::env::var("XEO_PG_TENANT_PORT")
        .unwrap_or_else(|_| "55433".into())
        .parse::<u16>()
        .unwrap();
    assert!(
        matches!(port, 55433 | 55434),
        "isolated tenant test port only"
    );
    let approval = ApprovedTenantPlan::new(
        port,
        &env("XEO_PG_TEST_DB"),
        &PathBuf::from(env("XEO_PG_TEST_CA")),
        &tenant,
        &s,
        &STEPS,
    )
    .unwrap();
    let mut bytes = fs::read(env(&format!("XEO_PG_TENANT_{which}_PASSWORD_FILE"))).unwrap();
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let p = Password::new(&bytes).unwrap();
    bytes.fill(0);
    (s, approval, p, uuid)
}
fn lookup(s: &Schema, name: &str, tenant: [u8; 16], id: u8) -> Vec<TypedValue> {
    let p = s
        .lookups()
        .iter()
        .find(|p| p.name() == name)
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid(tenant)).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([id; 16])).unwrap(),
    ]
}
fn customer(s: &Schema, tenant: [u8; 16], id: u8) -> Vec<TypedValue> {
    let p = s
        .inserts()
        .iter()
        .find(|p| p.name() == "add_customer")
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid(tenant)).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([id; 16])).unwrap(),
        TypedValue::new(
            &p[2].ty,
            Value::Text(
                match id {
                    23 => "cross-fk@example.invalid",
                    21 => "wrong-tenant@example.invalid",
                    31 => "recovered@example.invalid",
                    _ => "new@example",
                }
                .into(),
            ),
        )
        .unwrap(),
    ]
}
fn invoice(s: &Schema, tenant: [u8; 16], id: u8, customer: u8) -> Vec<TypedValue> {
    let p = s
        .inserts()
        .iter()
        .find(|p| p.name() == "add_invoice")
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid(tenant)).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([id; 16])).unwrap(),
        TypedValue::new(&p[2].ty, Value::Uuid([customer; 16])).unwrap(),
        TypedValue::new(&p[3].ty, Value::U64(84)).unwrap(),
    ]
}
fn success(which: &str) {
    let (s, a, p, u) = fixture(which);
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    let seed = t.lookup_next(&lookup(&s, "find_customer", u, 7)).unwrap();
    assert!(
        matches!(seed.value(),Value::Text(x) if x==if which=="A"{"seed-a@example.invalid"}else{"seed-b@example.invalid"})
    );
    t.insert_next(&customer(&s, u, 11)).unwrap();
    let v = t.lookup_next(&lookup(&s, "find_customer", u, 11)).unwrap();
    assert!(matches!(v.value(),Value::Text(x) if x=="new@example"));
    t.insert_next(&invoice(&s, u, 12, 11)).unwrap();
    let v = t.lookup_next(&lookup(&s, "find_invoice", u, 12)).unwrap();
    assert!(matches!(v.value(), Value::U64(84)));
    let r = t.commit().unwrap();
    assert_eq!((r.completed(), r.lookups(), r.affected_rows()), (5, 3, 2));
}
fn sticky(mut t: TenantTransactionPlan, f: F, n: usize) {
    assert_eq!(t.completed(), n);
    assert_eq!(t.rollback_status(), Some(R::Confirmed));
    let e = E::RollbackOnly {
        failure: f,
        rollback: R::Confirmed,
    };
    assert!(matches!(t.lookup_next(&[]),Err(x) if x==e));
    assert_eq!(t.insert_next(&[]), Err(e));
    assert!(matches!(t.commit(),Err(x) if x==e));
}
#[test]
#[ignore = "isolated tenant fixture"]
fn tenant_success_a() {
    success("A")
}
#[test]
#[ignore = "isolated tenant fixture"]
fn tenant_success_b() {
    success("B")
}
#[test]
#[ignore = "isolated tenant fixture with B-only customer 8"]
fn tenant_cross_lookup_missing() {
    let (s, a, p, u) = fixture("A");
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    let f = F {
        step: 1,
        expected: Some(K::Lookup),
        attempted: Some(K::Lookup),
        reason: M::RequiredRowMissing,
    };
    assert!(
        matches!(t.lookup_next(&lookup(&s,"find_customer",u,8)),Err(E::Operation{failure,rollback:R::Confirmed}) if failure==f)
    );
    sticky(t, f, 0);
}
#[test]
#[ignore = "isolated tenant fixture"]
fn tenant_wrong_lookup_uuid() {
    let (s, a, p, _) = fixture("A");
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    let f = F {
        step: 1,
        expected: Some(K::Lookup),
        attempted: Some(K::Lookup),
        reason: M::TenantMismatch,
    };
    assert!(
        matches!(t.lookup_next(&lookup(&s,"find_customer",uuid("B"),7)),Err(E::Operation{failure,rollback:R::Confirmed}) if failure==f)
    );
    sticky(t, f, 0);
}
#[test]
#[ignore = "isolated tenant fixture"]
fn tenant_wrong_insert_uuid() {
    let (s, a, p, u) = fixture("A");
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    t.lookup_next(&lookup(&s, "find_customer", u, 7)).unwrap();
    let f = F {
        step: 2,
        expected: Some(K::Insert),
        attempted: Some(K::Insert),
        reason: M::TenantMismatch,
    };
    assert_eq!(
        t.insert_next(&customer(&s, uuid("B"), 21)),
        Err(E::Operation {
            failure: f,
            rollback: R::Confirmed
        })
    );
    sticky(t, f, 1);
}
#[test]
#[ignore = "isolated tenant fixture"]
fn tenant_cross_fk_rolls_back() {
    let (s, a, p, u) = fixture("A");
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    t.lookup_next(&lookup(&s, "find_customer", u, 7)).unwrap();
    t.insert_next(&customer(&s, u, 23)).unwrap();
    t.lookup_next(&lookup(&s, "find_customer", u, 23)).unwrap();
    let f = F {
        step: 4,
        expected: Some(K::Insert),
        attempted: Some(K::Insert),
        reason: M::InsertStatement(xeo_postgres::WriteReason::ForeignKey),
    };
    assert_eq!(
        t.insert_next(&invoice(&s, u, 24, 8)),
        Err(E::Operation {
            failure: f,
            rollback: R::Confirmed
        })
    );
    sticky(t, f, 3);
}
fn drift(reason: C) {
    let (_, a, p, _) = fixture("A");
    match begin_tenant_plan(&a, &p) {
        Err(E::TenantCatalog {
            reason: r,
            rollback: R::Confirmed,
        }) if r == reason => {}
        Err(other) => panic!("expected catalog {reason:?}, got {other:?}"),
        Ok(_) => panic!("catalog drift accepted"),
    }
}
#[test]
#[ignore = "isolated catalog role INHERIT or membership drift"]
fn tenant_drift_role() {
    drift(C::Role)
}
#[test]
#[ignore = "isolated catalog privilege/TEMP/extra grants drift"]
fn tenant_drift_privilege() {
    drift(C::Privilege)
}
#[test]
#[ignore = "isolated catalog FORCE off/user trigger/table inventory drift"]
fn tenant_drift_table() {
    drift(C::Table)
}
#[test]
#[ignore = "isolated catalog column drift"]
fn tenant_drift_column() {
    drift(C::Column)
}
#[test]
#[ignore = "isolated catalog policy drift"]
fn tenant_drift_policy() {
    drift(C::Policy)
}
#[test]
#[ignore = "isolated catalog FK/UQ/PK constraint drift"]
fn tenant_drift_constraint() {
    drift(C::Constraint)
}
#[test]
#[ignore = "isolated catalog index inventory drift"]
fn tenant_drift_index() {
    drift(C::Index)
}
#[test]
#[ignore = "isolated catalog elevated role rejection"]
fn tenant_drift_elevated() {
    let (_, a, p, _) = fixture("A");
    assert!(matches!(
        begin_tenant_plan(&a, &p),
        Err(E::Begin {
            cleanup_confirmed: true
        })
    ));
}

#[test]
#[ignore = "isolated catalog text collation drift"]
fn tenant_drift_collation() {
    drift(C::Column)
}

#[test]
#[ignore = "isolated restored tenant catalog fixture"]
fn tenant_recovered_after_drift() {
    let (s, a, p, u) = fixture("A");
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    let seed = t.lookup_next(&lookup(&s, "find_customer", u, 7)).unwrap();
    assert!(matches!(seed.value(),Value::Text(x) if x=="seed-a@example.invalid"));
    t.insert_next(&customer(&s, u, 31)).unwrap();
    let v = t.lookup_next(&lookup(&s, "find_customer", u, 31)).unwrap();
    assert!(matches!(v.value(),Value::Text(x) if x=="recovered@example.invalid"));
    t.insert_next(&invoice(&s, u, 32, 31)).unwrap();
    let v = t.lookup_next(&lookup(&s, "find_invoice", u, 32)).unwrap();
    assert!(matches!(v.value(), Value::U64(84)));
    let r = t.commit().unwrap();
    assert_eq!((r.completed(), r.lookups(), r.affected_rows()), (5, 3, 2));
}

#[test]
#[ignore = "isolated catalog effective row_security off"]
fn tenant_drift_row_security() {
    drift(C::Privilege)
}

#[test]
#[ignore = "isolated validated FK with disabled internal trigger"]
fn tenant_drift_fk_trigger() {
    drift(C::Constraint)
}
#[test]
#[ignore = "isolated effective session_replication_role drift"]
fn tenant_drift_replication_role() {
    drift(C::Privilege)
}

#[test]
#[ignore = "isolated tenant fixture after applying exact additive migration"]
fn migration_old_tenant_runtime_rejects_added_columns() {
    migration_old_rejects("A")
}
#[test]
#[ignore = "isolated tenant fixture after applying exact additive migration"]
fn migration_old_tenant_runtime_rejects_added_columns_b() {
    migration_old_rejects("B")
}
fn migration_old_rejects(which: &str) {
    let (_, a, p, _) = fixture_source(
        which,
        include_str!("../../../examples/postgresql_tenant_migration/old.xeo"),
    );
    assert!(matches!(
        begin_tenant_plan(&a, &p),
        Err(E::TenantCatalog {
            reason: C::Column,
            rollback: R::Confirmed
        })
    ));
}
#[test]
#[ignore = "isolated tenant fixture after applying exact additive migration"]
fn migration_new_tenant_runtime_accepts() {
    migration_new_accepts("A")
}
#[test]
#[ignore = "isolated tenant fixture after applying exact additive migration"]
fn migration_new_tenant_runtime_accepts_b() {
    migration_new_accepts("B")
}
fn migration_new_accepts(which: &str) {
    let (s, a, p, u) = fixture_source(
        which,
        include_str!("../../../examples/postgresql_tenant_migration/new.xeo"),
    );
    let mut t = begin_tenant_plan(&a, &p).unwrap();
    let seed = t.lookup_next(&lookup(&s, "find_customer", u, 7)).unwrap();
    assert!(
        matches!(seed.value(),Value::Text(x) if x==if which=="A"{"seed-a@example.invalid"}else{"seed-b@example.invalid"})
    );
    t.insert_next(&customer(&s, u, 11)).unwrap();
    assert!(
        matches!(t.lookup_next(&lookup(&s,"find_customer",u,11)).unwrap().value(),Value::Text(x) if x=="new@example")
    );
    t.insert_next(&invoice(&s, u, 12, 11)).unwrap();
    assert!(matches!(
        t.lookup_next(&lookup(&s, "find_invoice", u, 12))
            .unwrap()
            .value(),
        Value::U64(84)
    ));
    let r = t.commit().unwrap();
    assert_eq!((r.completed(), r.lookups(), r.affected_rows()), (5, 3, 2));
}
