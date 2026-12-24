use xeo_compiler::db::{self, migration::compare};
const SOURCE: &str = include_str!("../../examples/postgresql_outbox/billing.xeo");
#[test]
fn sealed_outbox_exact_schema_and_dedicated_parameterized_plan() {
    let s = db::parse_schema(SOURCE).unwrap();
    assert!(s.has_outbox() && !s.is_tenant_scoped());
    assert_eq!(s.enqueues().len(), 1);
    assert_eq!(s.inserts().len(), 1);
    assert_eq!(s.lookups().len(), 1);
    let p = &s.enqueues()[0];
    assert_eq!(p.sql(),"INSERT INTO \"public\".\"outbox_events\" (\"id\", \"idempotency_key\", \"topic\", \"payload\") VALUES ($1, $2, $3, $4)");
    assert_eq!(
        p.parameters()
            .iter()
            .map(|x| x.ty.name())
            .collect::<Vec<_>>(),
        ["EventId", "EventKey", "String", "String"]
    );
    let ddl = s.ddl();
    assert!(ddl.contains("CONSTRAINT \"__xeo_pk_1_0\" PRIMARY KEY (\"id\")"));
    assert!(ddl.contains("CONSTRAINT \"__xeo_uq_1_1\" UNIQUE (\"idempotency_key\")"));
    let json = s.snapshot_json();
    assert!(
        json.contains("xeo-postgresql-schema-v7")
            && json.contains("\"required_capability\":\"Enqueue\"")
            && json.contains("\"external_dispatch_supported\": false")
    );
    assert_eq!(db::parse_schema(SOURCE).unwrap().snapshot_json(), json);
    let changed = db::parse_schema(&SOURCE.replace(
        "cents: UInt64\n}",
        "cents: UInt64\n    note: Optional<String>\n}",
    ))
    .unwrap();
    assert!(compare(&s, &changed).sql().is_none());
}
#[test]
fn rejects_outbox_escape_or_incomplete_shape() {
    for bad in [
        SOURCE.replace("@outbox ", ""),
        SOURCE.replace("outbox_events", "events"),
        SOURCE.replace("@outbox @table", "@tenantScoped @outbox @table"),
        SOURCE.replace(
            "@unique idempotency_key: EventKey",
            "@unique idempotency_key: EventId",
        ),
        SOURCE.replace(
            "@unique idempotency_key: EventKey",
            "idempotency_key: EventKey",
        ),
        SOURCE.replace("@primary id: EventId", "@primary id: UUID"),
        SOURCE.replace("payload: String\n}", "payload: Optional<String>\n}"),
        SOURCE.replace("payload: String\n}", "payload: String extra:Bool\n}"),
        SOURCE.replace(
            "topic: String\n    payload: String",
            "payload: String\n    topic: String",
        ),
        SOURCE.replace("enqueue publish_invoice", "insert publish_invoice"),
        SOURCE.replace("insert add_invoice", "enqueue add_invoice"),
        SOURCE
            .replace(
                "key:EventKey,topic:String,payload:String",
                "key:EventKey,topic:String",
            )
            .replace(":topic,:payload", ":topic,:topic"),
        SOURCE.replace(":id,:key,:topic,:payload", ":key,:id,:topic,:payload"),
        SOURCE.replace(
            "cents: UInt64\n}",
            "cents: UInt64 @references(Event.id) event:EventId\n}",
        ),
        format!("{SOURCE}\nquery events(){{SELECT id FROM Event}}"),
        format!("{SOURCE}\nlookup event(id:EventId){{SELECT payload FROM Event WHERE id=:id}}"),
        SOURCE
            .split("enqueue publish_invoice")
            .next()
            .unwrap()
            .to_owned(),
    ] {
        assert!(
            db::parse_schema(&bad).is_err(),
            "unexpected accepted source {bad}"
        );
    }
}
#[test]
fn rejects_marked_schema_from_all_existing_native_profiles() {
    let read = format!("{SOURCE}\nfn main(){{db.expectOne(test,UInt8(1),UInt8(1))}}");
    assert!(xeo_compiler::check(&read).is_err());
    let base = SOURCE.replace(
        "lookup obtain_invoice(id:InvoiceId) {\n    SELECT cents FROM Invoice WHERE id=:id\n}\n",
        "",
    );
    let write = format!("{base}\nfn main(){{transaction db {{}}}}");
    assert!(xeo_compiler::check(&write).is_err());
    let ordered = format!("{SOURCE}\nfn main(){{transaction db plan {{}}}}");
    assert!(db::parse_ordered_application(&ordered).is_err());
    assert!(db::parse_tenant_ordered_application(&ordered).is_err());
    assert!(db::parse_mixed_application(&ordered).is_err());
}
