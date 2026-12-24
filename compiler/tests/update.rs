use xeo_compiler::db::{self, migration::compare};
const SOURCE: &str = include_str!("../../examples/postgresql_update/billing.xeo");
#[test]
fn exact_primary_bound_update_plan_and_snapshot() {
    let s = db::parse_schema(SOURCE).unwrap();
    assert!(s.has_updates());
    assert_eq!(s.updates().len(), 2);
    let p = s
        .updates()
        .iter()
        .find(|p| p.name() == "revise_invoice")
        .unwrap();
    assert_eq!(
        p.sql(),
        "UPDATE \"public\".\"invoices\" SET \"cents\" = $2 WHERE \"id\" OPERATOR(pg_catalog.=) $1"
    );
    assert_eq!(
        p.parameters()
            .iter()
            .map(|p| p.ty.name())
            .collect::<Vec<_>>(),
        ["InvoiceId", "UInt64"]
    );
    assert_eq!(p.assignments(), &[("cents".into(), 2)]);
    assert_eq!(p.predicate(), &("id".into(), 1));
    let json = s.snapshot_json();
    assert!(
        json.contains("xeo-postgresql-schema-v9")
            && json.contains("\"required_capability\":\"Update\"")
            && json.contains("\"expected_affected_rows\":1")
    );
    let old = db::parse_schema(&SOURCE[..SOURCE.find("update revise_invoice").unwrap()]).unwrap();
    assert_eq!(old.ddl(), s.ddl());
    assert!(!old.has_updates());
    assert!(old.snapshot_json().contains("xeo-postgresql-schema-v4"));
    assert!(compare(&old, &s).sql().is_none());
    let multiple=SOURCE.replace("id:InvoiceId,cents:UInt64) {\n    UPDATE Invoice SET cents=:cents","id:InvoiceId,cents:UInt64,installments:UInt8) {\n    UPDATE Invoice SET installments=:installments,cents=:cents");
    let m = db::parse_schema(&multiple).unwrap();
    assert_eq!(
        m.updates()[0].assignments(),
        &[("installments".into(), 3), ("cents".into(), 2)]
    );
}
#[test]
fn reject_raw_or_ambiguous_update_authority() {
    for bad in [
        SOURCE.replace("WHERE id=:id\n}", "WHERE cents=:cents\n}"),
        SOURCE.replace("SET cents=:cents", "SET id=:id"),
        SOURCE.replace("SET cents=:cents", "SET cents=:cents,cents=:cents"),
        SOURCE.replace("SET cents=:cents", "SET cents=42"),
        SOURCE.replace("SET cents=:cents", "SET cents=:cents+1"),
        SOURCE.replace("WHERE id=:id", "WHERE id=:id OR id=:id"),
        SOURCE.replace("WHERE id=:id\n}", "WHERE id=:id RETURNING id\n}"),
        SOURCE.replace("WHERE id=:id\n}", "WHERE id=42\n}"),
        SOURCE.replace("UPDATE Invoice SET", "UPDATE Invoice SET missing=:cents,"),
        SOURCE.replace(
            "update revise_invoice(id:InvoiceId,cents:UInt64)",
            "update revise_invoice(id:UUID,cents:UInt64)",
        ),
        SOURCE.replace(
            "update revise_invoice(id:InvoiceId,cents:UInt64)",
            "update revise_invoice(id:InvoiceId,cents:UInt8)",
        ),
        SOURCE.replace(
            "update revise_invoice(id:InvoiceId,cents:UInt64)",
            "update revise_invoice(id:InvoiceId,cents:UInt64, unused:Bool)",
        ),
        SOURCE.replace("    cents: UInt64", "    cents: Optional<UInt64>"),
        SOURCE.replace("update revise_invoice", "update add_invoice"),
        SOURCE.replace(
            "UPDATE Invoice SET cents=:cents",
            "UPDATE unknown SET cents=:cents",
        ),
        format!(
            "{}\n{}",
            include_str!("../../examples/postgresql_outbox/billing.xeo"),
            "update x(id:InvoiceId,cents:UInt64){UPDATE Invoice SET cents=:cents WHERE id=:id}"
        ),
        format!(
            "{}\n{}",
            include_str!("../../examples/postgresql_tenant_runtime/billing.xeo"),
            "update x(id:InvoiceId,cents:UInt64){UPDATE Invoice SET cents=:cents WHERE id=:id}"
        ),
    ] {
        assert!(db::parse_schema(&bad).is_err(), "accepted {bad}");
    }
    for src in [
        format!("{SOURCE}\nfn main(){{transaction db plan {{}}}}"),
        format!("{SOURCE}\nfn main(){{transaction db outbox plan {{}}}}"),
        format!("{SOURCE}\nfn main(){{transaction db tenant plan {{}}}}"),
    ] {
        assert!(db::parse_ordered_application(&src).is_err());
        assert!(db::parse_tenant_ordered_application(&src).is_err());
        assert!(db::parse_outbox_ordered_application(&src).is_err());
        assert!(db::parse_mixed_application(&src).is_err());
        assert!(db::parse_write_application(&src).is_err());
    }
}
