use xeo_compiler::db::parse_schema;
const SOURCE: &str = include_str!("../../examples/postgresql_version/billing.xeo");

#[test]
fn version_update_is_sealed_and_metadata_explicit() {
    let s = parse_schema(SOURCE).unwrap();
    assert!(s.has_versions());
    assert_eq!(
        s.updates()[0].version_predicate(),
        Some(&("version".into(), 2))
    );
    assert_eq!(
        s.updates()[0].sql(),
        r#"UPDATE "public"."invoices" SET "cents" = $3, "version" = "version" OPERATOR(pg_catalog.+) 1::pg_catalog.numeric WHERE "id" OPERATOR(pg_catalog.=) $1 AND "version" OPERATOR(pg_catalog.=) $2"#
    );
    assert!(s.snapshot_json().contains("xeo-postgresql-schema-v10"));
    assert!(s.snapshot_json().contains(r#""version_key": "version""#));
    assert!(s
        .snapshot_json()
        .contains(r#""zero_rows":"VersionConflictOrMissing""#));
    assert!(s.ddl().contains("18446744073709551615"));
    assert!(s.ddl().contains(r#""__xeo_version_1_2" CHECK"#));
}
#[test]
fn version_update_rejects_blind_or_ambiguous_operations() {
    for (a, b) in [
        (
            "@version version: InvoiceVersion",
            "@version version: UInt64",
        ),
        (
            "@version version: InvoiceVersion",
            "@version @unique version: InvoiceVersion",
        ),
        (
            "@version version: InvoiceVersion",
            "@version @index version: InvoiceVersion",
        ),
        (
            "@version version: InvoiceVersion",
            "@version version: Optional<InvoiceVersion>",
        ),
        (
            "@version version: InvoiceVersion",
            "@version version: InvoiceVersion @version other:InvoiceVersion",
        ),
        (" AND version=:expected", ""),
        (" AND version=:expected", " AND cents=:expected"),
        ("expected:InvoiceVersion", "expected:UInt64"),
        ("SET cents=:cents", "SET cents=:cents, version=:expected"),
        (
            "@version version: InvoiceVersion",
            "version: InvoiceVersion",
        ),
    ] {
        assert!(parse_schema(&SOURCE.replace(a, b)).is_err(), "{a} -> {b}");
    }
    let bad = format!("{SOURCE}\ninsert seed(id:InvoiceId,cents:UInt64,v:InvoiceVersion){{INSERT INTO Invoice(id,cents,version) VALUES(:id,:cents,:v)}}");
    assert!(parse_schema(&bad).is_err());
}
