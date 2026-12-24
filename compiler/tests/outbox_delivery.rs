use xeo_compiler::db::{self, migration::compare};
const V7: &str = include_str!("../../examples/postgresql_outbox/billing.xeo");
const V8: &str = include_str!("../../examples/postgresql_outbox_delivery/billing.xeo");
#[test]
fn opt_in_adds_only_generated_delivery_ledger() {
    let old = db::parse_schema(V7).unwrap();
    let new = db::parse_schema(V8).unwrap();
    assert!(old.has_outbox() && !old.has_delivery());
    assert!(new.has_outbox() && new.has_delivery());
    assert_eq!(new.models().len(), old.models().len());
    assert_eq!(new.enqueues(), old.enqueues());
    let ddl = old.ddl();
    let upgraded = new.ddl();
    assert!(upgraded.starts_with(ddl.strip_suffix("COMMIT;\n").unwrap()));
    for term in ["CREATE TABLE \"public\".\"outbox_delivery\"","\"event_id\" UUID NOT NULL","\"attempt\" INTEGER NOT NULL","\"lease_token\" UUID NOT NULL","\"claimed_at\" TIMESTAMPTZ NOT NULL","\"lease_until\" TIMESTAMPTZ NOT NULL","\"acked_at\" TIMESTAMPTZ,","CONSTRAINT \"__xeo_delivery_fk\" FOREIGN KEY (\"event_id\") REFERENCES \"public\".\"outbox_events\" (\"id\") ON UPDATE RESTRICT ON DELETE RESTRICT NOT DEFERRABLE","CHECK (\"attempt\" >= 1 AND \"attempt\" <= 5)","CHECK (\"acked_at\" IS NULL OR (\"acked_at\" >= \"claimed_at\" AND \"acked_at\" < \"lease_until\"))"]{assert!(upgraded.contains(term),"{term}");}
    assert!(old.snapshot_json().contains("xeo-postgresql-schema-v7"));
    assert!(!old.snapshot_json().contains("\"delivery\""));
    assert!(
        new.snapshot_json().contains("xeo-postgresql-schema-v8")
            && new.snapshot_json().contains("\"max_attempts\":5")
    );
    assert!(compare(&old, &new).sql().is_none());
    assert!(compare(&new, &old).sql().is_none());
}
#[test]
fn reserved_ledger_not_source_model_or_native_access() {
    for bad in [
        V8.replace("@outboxDelivery @outbox", "@outboxDelivery"),
        V8.replace("@outboxDelivery @outbox", "@outbox @outboxDelivery"),
        V8.replace("@table(\"outbox_events\")", "@table(\"outbox_delivery\")"),
        V8.replace("@table(\"invoices\")", "@table(\"outbox_delivery\")"),
        format!("{V8}\n@table(\"outbox_delivery\") model Ledger{{@primary id:UUID}}"),
        format!("{V8}\nquery ledger(){{SELECT id FROM Ledger}}"),
    ] {
        assert!(db::parse_schema(&bad).is_err(), "{bad}");
    }
    assert!(
        db::parse_ordered_application(&format!("{V8}\nfn main(){{transaction db plan {{}}}}"))
            .is_err()
    );
}
