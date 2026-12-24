#![cfg(feature = "libpq")]
use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::{
    ApprovedTenantPlan, AuthorizedTenant, MixedFailure as M, Password, PlanError as E, PoolConfig,
    PoolError as P, RollbackCertainty as R, StepSpec as S, TenantCatalogError as C, TenantPool,
    TenantTransactionPlan, TypedValue, Value,
};
const STEPS: [S<'static>; 5] = [
    S::Lookup("find_customer"),
    S::Insert("add_customer"),
    S::Lookup("find_customer"),
    S::Insert("add_invoice"),
    S::Lookup("find_invoice"),
];
fn env(n: &str) -> String {
    std::env::var(n).expect("isolated tenant pool fixture environment")
}
fn uuid(which: &str) -> [u8; 16] {
    let x = env(&format!("XEO_PG_TENANT_{which}_HEX"));
    assert_eq!(x.len(), 32);
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&x[2 * i..2 * i + 2], 16).unwrap()
    }
    out
}
fn config(max: usize, pending: usize) -> PoolConfig {
    PoolConfig::new(
        max,
        pending,
        Duration::from_secs(8),
        Duration::from_secs(30),
        Duration::from_secs(120),
    )
    .unwrap()
}
fn fixture(which: &str, config: PoolConfig) -> (Schema, TenantPool, [u8; 16]) {
    let s = parse_schema(include_str!(
        "../../../examples/postgresql_tenant_runtime/billing.xeo"
    ))
    .unwrap();
    let u = uuid(which);
    let a = ApprovedTenantPlan::new(
        55433,
        &env("XEO_PG_TEST_DB"),
        &PathBuf::from(env("XEO_PG_TEST_CA")),
        &AuthorizedTenant::new(u),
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
    (s, TenantPool::new(a, p, config).unwrap(), u)
}
fn lookup(s: &Schema, name: &str, u: [u8; 16], id: u8) -> Vec<TypedValue> {
    let p = s
        .lookups()
        .iter()
        .find(|p| p.name() == name)
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid(u)).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([id; 16])).unwrap(),
    ]
}
fn customer(s: &Schema, u: [u8; 16], id: u8) -> Vec<TypedValue> {
    let p = s
        .inserts()
        .iter()
        .find(|p| p.name() == "add_customer")
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid(u)).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([id; 16])).unwrap(),
        TypedValue::new(&p[2].ty, Value::Text(format!("pool-{id}@example.invalid"))).unwrap(),
    ]
}
fn invoice(s: &Schema, u: [u8; 16], id: u8, customer: u8) -> Vec<TypedValue> {
    let p = s
        .inserts()
        .iter()
        .find(|p| p.name() == "add_invoice")
        .unwrap()
        .parameters();
    vec![
        TypedValue::new(&p[0].ty, Value::Uuid(u)).unwrap(),
        TypedValue::new(&p[1].ty, Value::Uuid([id; 16])).unwrap(),
        TypedValue::new(&p[2].ty, Value::Uuid([customer; 16])).unwrap(),
        TypedValue::new(&p[3].ty, Value::U64(84)).unwrap(),
    ]
}
fn complete(s: &Schema, t: &mut TenantTransactionPlan, u: [u8; 16], id: u8) {
    let seed = t.lookup_next(&lookup(s, "find_customer", u, 7)).unwrap();
    assert!(
        matches!(seed.value(),Value::Text(x) if x=="seed-a@example.invalid"||x=="seed-b@example.invalid")
    );
    t.insert_next(&customer(s, u, id)).unwrap();
    let v = t.lookup_next(&lookup(s, "find_customer", u, id)).unwrap();
    assert!(matches!(v.value(),Value::Text(x) if *x==format!("pool-{id}@example.invalid")));
    t.insert_next(&invoice(s, u, id + 1, id)).unwrap();
    let v = t
        .lookup_next(&lookup(s, "find_invoice", u, id + 1))
        .unwrap();
    assert!(matches!(v.value(), Value::U64(84)));
}
fn pause(text: &str) {
    println!("{text}");
    std::io::stdout().flush().unwrap();
    thread::sleep(Duration::from_secs(3));
}
fn pending(pool: &TenantPool, n: usize) {
    let until = Instant::now() + Duration::from_secs(3);
    while pool.stats().pending != n {
        assert!(Instant::now() < until, "expected FIFO queue {n}");
        thread::sleep(Duration::from_millis(2));
    }
}
fn empty(pool: &TenantPool) {
    let s = pool.stats();
    assert_eq!(
        (s.total, s.idle, s.leased, s.connecting, s.closing),
        (0, 0, 0, 0, 0)
    );
}
#[test]
#[ignore = "isolated TLS tenant pool and independent backend observer"]
fn pool_reuses_confirmed_commits() {
    let (s, p, u) = fixture("A", config(1, 2));
    empty(&p);
    let mut t = p.acquire().unwrap();
    let pid = t.backend_pid().unwrap();
    assert_eq!(p.stats().leased, 1);
    complete(&s, &mut t, u, 41);
    let r = t.commit().unwrap();
    assert_eq!((r.completed(), r.affected_rows()), (5, 2));
    assert!(r.connection_recycled());
    assert_eq!((p.stats().total, p.stats().idle), (1, 1));
    pause(&format!("POOL_IDLE_AFTER_COMMIT {pid}"));
    let mut t = p.acquire().unwrap();
    assert_eq!(t.backend_pid(), Some(pid));
    println!("POOL_REUSED {pid}");
    complete(&s, &mut t, u, 43);
    assert!(t.commit().unwrap().connection_recycled());
    p.shutdown();
    empty(&p);
    assert!(p.stats().closed);
}
#[test]
#[ignore = "isolated TLS tenant pool FIFO and external observer"]
fn pool_bounds_fifo_overflow() {
    let (_, p, _) = fixture("A", config(2, 2));
    let t1 = p.acquire().unwrap();
    let t2 = p.acquire().unwrap();
    let a = t1.backend_pid().unwrap();
    let b = t2.backend_pid().unwrap();
    assert_ne!(a, b);
    assert_eq!((p.stats().total, p.stats().leased), (2, 2));
    pause(&format!("POOL_TWO_LEASES {a} {b}"));
    let (send, recv) = mpsc::channel();
    let s1 = send.clone();
    let pc = p.clone();
    let (release1, wait1) = mpsc::channel();
    let h1 = thread::spawn(move || {
        let t = pc.acquire().unwrap();
        s1.send(1).unwrap();
        wait1.recv_timeout(Duration::from_secs(10)).unwrap();
        t.rollback().unwrap();
    });
    pending(&p, 1);
    let pc = p.clone();
    let (release2, wait2) = mpsc::channel();
    let h2 = thread::spawn(move || {
        let t = pc.acquire().unwrap();
        send.send(2).unwrap();
        wait2.recv_timeout(Duration::from_secs(10)).unwrap();
        t.rollback().unwrap();
    });
    pending(&p, 2);
    assert!(matches!(p.acquire(), Err(P::QueueFull)));
    drop(t1);
    assert_eq!(recv.recv_timeout(Duration::from_secs(8)).unwrap(), 1);
    assert_eq!(p.stats().total, 2);
    assert_eq!(p.stats().pending, 1);
    release1.send(()).unwrap();
    h1.join().unwrap();
    assert_eq!(recv.recv_timeout(Duration::from_secs(8)).unwrap(), 2);
    release2.send(()).unwrap();
    h2.join().unwrap();
    drop(t2);
    empty(&p);
}
#[test]
#[ignore = "isolated TLS tenant pool timeout/shutdown"]
fn pool_queue_timeout_and_shutdown() {
    let c = PoolConfig::new(
        1,
        1,
        Duration::from_millis(500),
        Duration::from_secs(20),
        Duration::from_secs(60),
    )
    .unwrap();
    // First connection is local TLS; a conservative timeout if fixture
    // cannot establish it is a real test failure.
    let (_, p, _) = fixture("A", c);
    let t = p.acquire().unwrap();
    let pc = p.clone();
    let h = thread::spawn(move || assert!(matches!(pc.acquire(), Err(P::Timeout))));
    pending(&p, 1);
    h.join().unwrap();
    assert_eq!(p.stats().pending, 0);
    let pc = p.clone();
    let h = thread::spawn(move || assert!(matches!(pc.acquire(), Err(P::Closed))));
    pending(&p, 1);
    p.shutdown();
    h.join().unwrap();
    assert_eq!(p.stats().leased, 1);
    t.rollback().unwrap();
    empty(&p);
}
#[test]
#[ignore = "isolated TLS tenant pool disposal on rollback/drop/poison"]
fn pool_discard_rollback_drop_poison() {
    let (s, p, u) = fixture("A", config(1, 1));
    let t = p.acquire().unwrap();
    let a = t.backend_pid().unwrap();
    t.rollback().unwrap();
    empty(&p);
    let t = p.acquire().unwrap();
    let b = t.backend_pid().unwrap();
    assert_ne!(a, b);
    drop(t);
    empty(&p);
    let mut t = p.acquire().unwrap();
    let c = t.backend_pid().unwrap();
    assert_ne!(b, c);
    let mut wrong = u;
    wrong[0] ^= 1;
    assert!(
        matches!(t.lookup_next(&lookup(&s,"find_customer",wrong,7)),Err(E::Operation{failure,rollback:R::Confirmed}) if failure.reason==M::TenantMismatch)
    );
    assert!(t.backend_pid().is_none());
    empty(&p);
    let next = p.acquire().unwrap();
    assert_ne!(next.backend_pid(), Some(c));
    next.rollback().unwrap();
    assert!(matches!(
        t.commit(),
        Err(E::RollbackOnly {
            rollback: R::Confirmed,
            ..
        })
    ));
    empty(&p);
}
#[test]
#[ignore = "isolated TLS tenant pool expiry"]
fn pool_idle_and_lifetime_expiry() {
    let c = PoolConfig::new(
        1,
        1,
        Duration::from_secs(8),
        Duration::from_millis(100),
        Duration::from_secs(30),
    )
    .unwrap();
    let (s, p, u) = fixture("A", c);
    let mut t = p.acquire().unwrap();
    let pid = t.backend_pid().unwrap();
    complete(&s, &mut t, u, 45);
    assert!(t.commit().unwrap().connection_recycled());
    thread::sleep(Duration::from_millis(200));
    let t = p.acquire().unwrap();
    assert_ne!(t.backend_pid(), Some(pid));
    t.rollback().unwrap();
    empty(&p);
    let c = PoolConfig::new(
        1,
        1,
        Duration::from_secs(8),
        Duration::from_secs(2),
        Duration::from_secs(2),
    )
    .unwrap();
    let (s, p, u) = fixture("A", c);
    let mut t = p.acquire().unwrap();
    complete(&s, &mut t, u, 47);
    thread::sleep(Duration::from_millis(2100));
    let r = t.commit().unwrap();
    assert!(!r.connection_recycled());
    assert_eq!(r.affected_rows(), 2);
    empty(&p);
}
#[test]
#[ignore = "isolated TLS tenant pool shutdown committed receipt"]
fn pool_shutdown_active_commit() {
    let (s, p, u) = fixture("A", config(1, 1));
    let mut t = p.acquire().unwrap();
    complete(&s, &mut t, u, 49);
    p.shutdown();
    assert_eq!(p.stats().leased, 1);
    let r = t.commit().unwrap();
    assert_eq!(r.affected_rows(), 2);
    assert!(!r.connection_recycled());
    empty(&p);
    assert!(matches!(p.acquire(), Err(P::Closed)));
}
#[test]
#[ignore = "isolated two tenant roles"]
fn pool_isolated_tenants() {
    let (sa, a, ua) = fixture("A", config(1, 1));
    let (sb, b, ub) = fixture("B", config(1, 1));
    let mut ta = a.acquire().unwrap();
    let mut tb = b.acquire().unwrap();
    let pa = ta.backend_pid().unwrap();
    let pb = tb.backend_pid().unwrap();
    assert_ne!(pa, pb);
    complete(&sa, &mut ta, ua, 51);
    complete(&sb, &mut tb, ub, 51);
    assert!(ta.commit().unwrap().connection_recycled());
    assert!(tb.commit().unwrap().connection_recycled());
    let ta = a.acquire().unwrap();
    let tb = b.acquire().unwrap();
    assert_eq!(ta.backend_pid(), Some(pa));
    assert_eq!(tb.backend_pid(), Some(pb));
    ta.rollback().unwrap();
    tb.rollback().unwrap();
    empty(&a);
    empty(&b);
}
#[test]
#[ignore = "coordinated isolated policy drift after recycling"]
fn pool_catalog_drift_per_checkout() {
    let (s, p, u) = fixture("A", config(1, 1));
    let mut t = p.acquire().unwrap();
    let pid = t.backend_pid().unwrap();
    complete(&s, &mut t, u, 53);
    assert!(t.commit().unwrap().connection_recycled());
    pause(&format!("POOL_DRIFT_READY {pid}"));
    assert!(matches!(
        p.acquire(),
        Err(P::Transaction(E::TenantCatalog {
            reason: C::Policy,
            rollback: R::Confirmed
        }))
    ));
    empty(&p);
}
#[test]
#[ignore = "coordinated isolated actual backend termination"]
fn pool_backend_loss_discards() {
    let (s, p, u) = fixture("A", config(1, 1));
    let mut t = p.acquire().unwrap();
    let pid = t.backend_pid().unwrap();
    t.lookup_next(&lookup(&s, "find_customer", u, 7)).unwrap();
    pause(&format!("POOL_KILL_BACKEND {pid}"));
    assert!(matches!(
        t.insert_next(&customer(&s, u, 55)),
        Err(E::Operation {
            rollback: R::Unconfirmed,
            ..
        })
    ));
    empty(&p);
    let next = p.acquire().unwrap();
    assert_ne!(next.backend_pid(), Some(pid));
    next.rollback().unwrap();
    assert!(matches!(
        t.commit(),
        Err(E::RollbackOnly {
            rollback: R::Unconfirmed,
            ..
        })
    ));
    empty(&p);
}

#[test]
#[ignore = "coordinated isolated idle backend termination"]
fn pool_idle_backend_loss_discards() {
    let (s, p, u) = fixture("A", config(1, 1));
    let mut t = p.acquire().unwrap();
    let pid = t.backend_pid().unwrap();
    complete(&s, &mut t, u, 55);
    let r = t.commit().unwrap();
    assert_eq!(r.affected_rows(), 2);
    assert!(r.connection_recycled());
    pause(&format!("POOL_KILL_IDLE {pid}"));
    // A remote close may not update libpq's cached connection status until
    // the real BEGIN reads the socket. Either gate fails closed without a retry.
    assert!(matches!(
        p.acquire(),
        Err(P::Transaction(E::Connect(_) | E::Begin { .. }))
    ));
    empty(&p);
    let t = p.acquire().unwrap();
    assert_ne!(t.backend_pid(), Some(pid));
    t.rollback().unwrap();
    empty(&p);
}
