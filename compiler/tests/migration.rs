use xeo_compiler::db::{
    migration::{compare, Risk},
    parse_schema,
};
const OLD: &str = r#"import std.db type RowId=distinct UUID @table("rows") model Row {@primary id:RowId name:String}"#;
#[test]
fn exact_additive_sql_and_semantic_noop() {
    let old = parse_schema(OLD).unwrap();
    let changed = parse_schema(&OLD.replace(
        "name:String",
        "name:String note:Optional<String> tiny:Optional<UInt8> big:Optional<UInt64>",
    ))
    .unwrap();
    let diff = compare(&old, &changed);
    assert_eq!(diff.status(), "planned");
    assert_eq!(
        diff.changes().iter().map(|x| x.risk).collect::<Vec<_>>(),
        [Risk::Additive, Risk::LockAndScan, Risk::LockAndScan]
    );
    assert_eq!(diff.sql().unwrap(),"-- Xeo generated PostgreSQL additive migration v1; review before applying.\nBEGIN;\nSET LOCAL search_path = pg_catalog, pg_temp;\nALTER TABLE \"public\".\"rows\" ADD COLUMN \"note\" TEXT;\nALTER TABLE \"public\".\"rows\" ADD COLUMN \"tiny\" SMALLINT;\nALTER TABLE \"public\".\"rows\" ADD CONSTRAINT \"__xeo_ck_0_3\" CHECK (\"tiny\" >= 0 AND \"tiny\" <= 255);\nALTER TABLE \"public\".\"rows\" ADD COLUMN \"big\" NUMERIC;\nALTER TABLE \"public\".\"rows\" ADD CONSTRAINT \"__xeo_ck_0_4\" CHECK (\"big\" = pg_catalog.trunc(\"big\") AND \"big\" >= 0 AND \"big\" <= 18446744073709551615);\nCOMMIT;\n");
    let equivalent = parse_schema(&format!("\n{OLD}\n")).unwrap();
    assert_eq!(compare(&old, &equivalent).status(), "unchanged");
}
#[test]
fn unsafe_changes_block_entire_plan() {
    let old = parse_schema(OLD).unwrap();
    for (s, kind) in [
        (OLD.replace("name:String", ""), "field_removed_or_renamed"),
        (
            OLD.replace("name:String", "label:Optional<String>"),
            "field_removed_or_renamed",
        ),
        (
            OLD.replace("name:String", "name:UInt8"),
            "field_type_changed",
        ),
        (
            OLD.replace("name:String", "name:Optional<String>"),
            "nullability_changed",
        ),
        (
            OLD.replace("name:String", "name:String required:Bool"),
            "required_field_added",
        ),
        (
            OLD.replace("name:String", "name:String @index note:Optional<String>"),
            "annotated_field_added",
        ),
        (
            OLD.replace("name:String", "@unique name:String"),
            "constraint_changed",
        ),
        (
            OLD.replace("name:String", "@index name:String"),
            "index_changed",
        ),
        (
            OLD.replace(
                "@primary id:RowId name:String",
                "note:Optional<String> @primary id:RowId name:String",
            ),
            "field_ordinal_changed",
        ),
        (
            OLD.replace("model Row", "model Other"),
            "table_identity_or_ordinal_changed",
        ),
        (
            OLD.replace("\"rows\"", "\"other\""),
            "table_removed_or_renamed",
        ),
        (
            format!("{OLD} @table(\"extra\") model Extra {{@primary id:UInt8}}"),
            "table_added_or_renamed",
        ),
        (
            OLD.replace("distinct UUID", "distinct UInt64"),
            "nominal_declarations_changed",
        ),
        (
            format!("{OLD} query q(id:RowId){{SELECT name FROM Row WHERE id=:id}}"),
            "query_or_mutation_plans_changed",
        ),
        (
            OLD.replace("name:String", "name:UInt8 note:Optional<String>"),
            "field_type_changed",
        ),
    ] {
        let new = parse_schema(&s).unwrap_or_else(|e| panic!("{s}: {e:?}"));
        let diff = compare(&old, &new);
        assert_eq!(diff.status(), "blocked", "{s}");
        assert!(diff.sql().is_none());
        assert!(
            diff.changes().iter().any(|x| x.kind == kind),
            "{s}: {:?}",
            diff.changes()
        );
    }
}
#[test]
fn tracked_global_and_tenant_append_preserve_plan_and_policy() {
    for (old, new) in [
        (
            include_str!("../../examples/postgresql_migration/old.xeo"),
            include_str!("../../examples/postgresql_migration/new.xeo"),
        ),
        (
            include_str!("../../examples/postgresql_tenant_migration/old.xeo"),
            include_str!("../../examples/postgresql_tenant_migration/new.xeo"),
        ),
    ] {
        let old = parse_schema(old).unwrap();
        let new = parse_schema(new).unwrap();
        let diff = compare(&old, &new);
        assert_eq!(diff.status(), "planned");
        assert_eq!(diff.changes().len(), 2);
        let sql = diff.sql().unwrap();
        assert!(
            sql.contains("ADD COLUMN \"note\" TEXT")
                && sql.contains("ADD COLUMN \"adjustment\" SMALLINT")
        );
        assert!(!sql.contains("POLICY") && !sql.contains("DROP") && !sql.contains("CREATE TABLE"));
    }
}
