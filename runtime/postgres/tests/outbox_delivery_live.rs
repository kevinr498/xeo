#![cfg(feature = "libpq")]
use std::{
    fs,
    io::Write,
    path::PathBuf,
    sync::{Arc, Barrier},
    time::Duration,
};
use xeo_compiler::db::{parse_schema, Schema};
use xeo_postgres::*;
const SOURCE: &str = include_str!("../../../examples/postgresql_outbox_delivery/billing.xeo");
const PAYLOAD: &str = "invoice y'; DROP TABLE invoices; --";
struct Fixture {
    schema: Schema,
    port: u16,
    db: String,
    ca: PathBuf,
}
fn env(n: &str) -> String {
    std::env::var(n).expect("isolated outbox delivery fixture")
}
fn password(n: &str) -> Password {
    let mut b = fs::read(env(n)).unwrap();
    while matches!(b.last(), Some(b'\r' | b'\n')) {
        b.pop();
    }
    let p = Password::new(&b).unwrap();
    b.fill(0);
    p
}
impl Fixture {
    fn new() -> Self {
        let port = std::env::var("XEO_PG_DELIVERY_PORT")
            .unwrap_or_else(|_| "55433".into())
            .parse()
            .unwrap();
        assert!(matches!(port, 55433 | 55434));
        Self {
            schema: parse_schema(SOURCE).unwrap(),
            port,
            db: env("XEO_PG_TEST_DB"),
            ca: PathBuf::from(env("XEO_PG_TEST_CA")),
        }
    }
    fn app(&self) -> (ApprovedTransactionPlan, Password) {
        (
            ApprovedTransactionPlan::new(
                self.port,
                &self.db,
                &env("XEO_PG_OUTBOX_ROLE"),
                &self.ca,
                &self.schema,
                &[
                    StepSpec::Insert("add_invoice"),
                    StepSpec::Enqueue("publish_invoice"),
                ],
            )
            .unwrap(),
            password("XEO_PG_OUTBOX_PASSWORD_FILE"),
        )
    }
    fn dispatcher(&self) -> (ApprovedDispatcher, Password) {
        (
            ApprovedDispatcher::new(
                self.port,
                &self.db,
                &env("XEO_PG_DISPATCH_ROLE"),
                &self.ca,
                &self.schema,
            )
            .unwrap(),
            password("XEO_PG_DISPATCH_PASSWORD_FILE"),
        )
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
    fn enqueue(&self, invoice: u8, event: u8, key: u8, pause: bool) {
        let (a, p) = self.app();
        let mut t = begin_transaction_plan(&a, &p).unwrap();
        t.insert_next(&self.invoice(invoice)).unwrap();
        t.enqueue_next(&self.event(event, key)).unwrap();
        if pause {
            mark("DELIVERY_ENQUEUE_UNCOMMITTED")
        }
        assert_eq!(t.commit().unwrap().enqueued(), 1);
    }
}
fn mark(s: &str) {
    println!("{s}");
    std::io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(3))
}
fn got(r: Result<ClaimOutcome, DeliveryError>) -> Claim {
    match r.unwrap() {
        ClaimOutcome::Claimed(c) => c,
        _ => panic!("expected committed claim"),
    }
}
fn verify(c: &Claim, id: u8, key: u8, attempt: u8) {
    assert_eq!(c.event_id(), [id; 16]);
    assert_eq!(c.idempotency_key(), [key; 16]);
    assert_eq!(c.attempt(), attempt);
    assert_eq!(c.topic(), "invoice.created");
    assert_eq!(c.payload(), PAYLOAD);
    assert_eq!(c.lease_deadline_utc().len(), 27);
}
#[test]
#[ignore = "isolated v8 outbox delivery fixture"]
fn delivery_enqueue_visibility() {
    Fixture::new().enqueue(11, 21, 31, true)
}
#[test]
#[ignore = "isolated v8 delivery fixture, no eligible committed event"]
fn delivery_claim_none() {
    let f = Fixture::new();
    let (a, p) = f.dispatcher();
    assert!(matches!(claim(&a, &p, 30), Ok(ClaimOutcome::None)));
}
#[test]
#[ignore = "isolated v8 event21/key31 committed"]
fn delivery_concurrent_claim_and_ack() {
    let f = Fixture::new();
    let (a, p) = f.dispatcher();
    let a = Arc::new(a);
    let p = Arc::new(p);
    let b = Arc::new(Barrier::new(3));
    let handles = (0..2)
        .map(|_| {
            let (a, p, b) = (a.clone(), p.clone(), b.clone());
            std::thread::spawn(move || {
                b.wait();
                claim(&a, &p, 60)
            })
        })
        .collect::<Vec<_>>();
    b.wait();
    let mut winner = None;
    for h in handles {
        match h.join().unwrap().unwrap() {
            ClaimOutcome::Claimed(c) => {
                assert!(winner.is_none());
                winner = Some(c)
            }
            ClaimOutcome::None | ClaimOutcome::Contended => {}
        }
    }
    let c = winner.expect("exact one committed winner");
    verify(&c, 21, 31, 1);
    mark("DELIVERY_CLAIM_COMMITTED");
    assert!(acknowledge(&a, &p, c).unwrap().confirmed());
    assert!(matches!(claim(&a, &p, 30), Ok(ClaimOutcome::None)));
}
#[test]
#[ignore = "isolated v8 delivery fixture, prior event21 acked"]
fn delivery_expiry_reclaim_stale_ack() {
    let f = Fixture::new();
    f.enqueue(12, 22, 32, false);
    let (a, p) = f.dispatcher();
    let old = got(claim(&a, &p, 1));
    verify(&old, 22, 32, 1);
    std::thread::sleep(Duration::from_millis(1400));
    let current = got(claim(&a, &p, 30));
    verify(&current, 22, 32, 2);
    assert!(matches!(
        acknowledge(&a, &p, old),
        Err(DeliveryError::Operation {
            reason: DeliveryFailure::Stale,
            rollback: RollbackCertainty::Confirmed
        })
    ));
    assert!(acknowledge(&a, &p, current).unwrap().confirmed());
    assert!(matches!(claim(&a, &p, 30), Ok(ClaimOutcome::None)));
}
#[test]
#[ignore = "isolated v8 delivery fixture, prior events acked"]
fn delivery_attempt_cap_and_expired_ack() {
    let f = Fixture::new();
    f.enqueue(13, 23, 33, false);
    let (a, p) = f.dispatcher();
    for attempt in 1..=5 {
        let c = got(claim(&a, &p, 1));
        verify(&c, 23, 33, attempt);
        std::thread::sleep(Duration::from_millis(1400));
        if attempt == 1 {
            assert!(matches!(
                acknowledge(&a, &p, c),
                Err(DeliveryError::Operation {
                    reason: DeliveryFailure::Stale,
                    rollback: RollbackCertainty::Confirmed
                })
            ));
        } else {
            drop(c)
        }
    }
    assert!(matches!(claim(&a, &p, 30), Ok(ClaimOutcome::None)));
}
#[test]
#[ignore = "isolated v8 delivery fixture with admin-induced bad dispatcher permissions/catalog"]
fn delivery_dispatcher_denied() {
    let f = Fixture::new();
    let (a, p) = f.dispatcher();
    assert!(matches!(
        claim(&a, &p, 30),
        Err(DeliveryError::Operation {
            rollback: RollbackCertainty::Confirmed,
            ..
        }) | Err(DeliveryError::Begin {
            cleanup_confirmed: true
        })
    ));
}
#[test]
#[ignore = "isolated v8 delivery fixture with admin-induced bad app ledger rights/catalog"]
fn delivery_app_denied() {
    let f = Fixture::new();
    let (a, p) = f.app();
    assert!(matches!(
        begin_transaction_plan(&a, &p),
        Err(PlanError::Begin {
            cleanup_confirmed: true
        })
    ));
}
#[test]
#[ignore = "isolated v8 delivery fixture, prior events acked or exhausted"]
fn delivery_wrong_approval_consumes_without_ack() {
    let f = Fixture::new();
    f.enqueue(14, 24, 34, false);
    let (a, p) = f.dispatcher();
    let (other, p2) = f.dispatcher();
    let c = got(claim(&a, &p, 1));
    verify(&c, 24, 34, 1);
    assert!(matches!(
        acknowledge(&other, &p2, c),
        Err(DeliveryError::Approval)
    ));
    std::thread::sleep(Duration::from_millis(1400));
    let current = got(claim(&a, &p, 30));
    verify(&current, 24, 34, 2);
    assert!(acknowledge(&a, &p, current).unwrap().confirmed());
}
#[test]
#[ignore = "isolated event25/key35 with expired attempt1 ledger held by admin for <2 seconds"]
fn delivery_claim_after_locked_expiry() {
    let f = Fixture::new();
    let (a, p) = f.dispatcher();
    println!("DELIVERY_LOCKED_CLAIM_START");
    std::io::stdout().flush().unwrap();
    match claim(&a, &p, 1) {
        Ok(ClaimOutcome::Claimed(c)) => {
            verify(&c, 25, 35, 2);
            println!("DELIVERY_LOCKED_CLAIM_FRESH");
        }
        Err(DeliveryError::Operation {
            reason: DeliveryFailure::Stale,
            rollback: RollbackCertainty::Confirmed,
        }) => println!("DELIVERY_LOCKED_CLAIM_STALE_ROLLBACK"),
        _ => panic!("locked candidate did not resolve safely"),
    }
    std::io::stdout().flush().unwrap();
}
