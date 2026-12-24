use xeo_compiler::{check, db};

#[test]
fn typed_schema_maps_every_scalar_width_and_preserves_nominal_identity() {
    let source = r#"import std.db
        type CustomerId = distinct UUID
        type InvoiceId = distinct UUID
        type CustomerCode = distinct Int64
        @table("invoices") model Invoice {
            @primary id: InvoiceId
            @index @references(Customer.id) customer_id: CustomerId
            @references(Customer.code) customer_code: Optional<CustomerCode>
            u8: UInt8 u16: UInt16 u32: UInt32 u64: UInt64
            i8: Int8 i16: Int16 i32: Int32 i64: Int
            enabled: Bool notes: Optional<String> external_id: UUID
        }
        @table("customers") model Customer {
            @primary id: CustomerId
            @unique code: CustomerCode
        }"#;
    let schema = db::parse_schema(source).unwrap();
    assert_eq!(
        schema
            .models()
            .iter()
            .map(|m| m.table.as_str())
            .collect::<Vec<_>>(),
        ["customers", "invoices"]
    );
    assert_eq!(schema.nominals().len(), 3);
    let invoices = &schema.models()[1];
    let get = |name: &str| invoices.fields.iter().find(|f| f.name == name).unwrap();
    assert_eq!(get("customer_id").ty.nominal.as_deref(), Some("CustomerId"));
    assert_eq!(get("id").ty.nominal.as_deref(), Some("InvoiceId"));
    assert!(get("customer_code").nullable);
    assert_eq!(
        get("customer_code").reference.as_ref().unwrap().table,
        "customers"
    );
    for (field, ty) in [
        ("u8", "SMALLINT"),
        ("u16", "INTEGER"),
        ("u32", "BIGINT"),
        ("u64", "NUMERIC"),
        ("i8", "SMALLINT"),
        ("i16", "SMALLINT"),
        ("i32", "INTEGER"),
        ("i64", "BIGINT"),
        ("enabled", "BOOLEAN"),
        ("notes", "TEXT"),
        ("external_id", "UUID"),
    ] {
        assert_eq!(get(field).ty.scalar.postgres_type(), ty, "{field}");
    }
    let sql = schema.ddl();
    assert!(sql.starts_with("-- Xeo generated PostgreSQL schema v1; review before applying.\nBEGIN;\nSET LOCAL search_path = pg_catalog, pg_temp;\n"));
    assert!(sql.ends_with("COMMIT;\n"));
    for text in ["\"u8\" >= 0 AND \"u8\" <= 255","\"u16\" <= 65535","\"u32\" <= 4294967295","\"u64\" = pg_catalog.trunc(\"u64\") AND \"u64\" >= 0 AND \"u64\" <= 18446744073709551615","\"i8\" >= -128 AND \"i8\" <= 127","\"customer_code\" BIGINT,","\"notes\" TEXT,","REFERENCES \"public\".\"customers\" (\"id\") ON UPDATE RESTRICT ON DELETE RESTRICT NOT DEFERRABLE","CREATE INDEX \"__xeo_ix_1_1\" ON \"public\".\"invoices\" (\"customer_id\")"] {assert!(sql.contains(text),"missing {text}: {sql}");}
    assert!(
        !sql.contains("NUMERIC(") && !sql.contains("CASCADE") && !sql.contains("IF NOT EXISTS")
    );
    let snapshot = schema.snapshot_json();
    assert!(snapshot.contains("\"nominal\": \"CustomerId\""));
    assert!(snapshot.contains("\"underlying\": \"Int64\""));
    assert!(snapshot.contains("\"max\": \"18446744073709551615\""));
    assert!(snapshot.contains("\"integral_check\": true"));
    assert!(snapshot.contains("\"nullable\": true"));
    assert!(check(source).is_err(), "schema must not enter native IR");
}
#[test]
fn schema_artifacts_are_deterministic_across_table_order_and_cyclic_references() {
    let a = r#"import std.db;
        type NodeId = distinct Int;
        @table("z_nodes") model Z { @primary id: NodeId; @references(A.id) a_id: Optional<NodeId>; }
        @table("a_nodes") model A { @primary id: NodeId, @references(Z.id) z_id: Optional<NodeId>, @references(A.id) parent_id: Optional<NodeId>, }"#;
    let b = r#"// reordered declarations and canonical Int alias
        import std.db
        @table("a_nodes") model A { @primary id: NodeId @references(Z.id) z_id: Optional<NodeId> @references(A.id) parent_id: Optional<NodeId> }
        @table("z_nodes") model Z { @primary id: NodeId @references(A.id) a_id: Optional<NodeId> }
        type NodeId = distinct Int64"#;
    let a = db::parse_schema(a).unwrap();
    let b = db::parse_schema(b).unwrap();
    assert_eq!(a.ddl(), b.ddl());
    assert_eq!(a.snapshot_json(), b.snapshot_json());
    let sql = a.ddl();
    assert!(sql.rfind("CREATE TABLE").unwrap() < sql.find("ALTER TABLE").unwrap());
    assert_eq!(sql.matches("FOREIGN KEY").count(), 3);
    let quoted =
        db::parse_schema("import std.db @table(\"order\") model Order { @primary select: Int } ")
            .unwrap();
    assert!(quoted
        .ddl()
        .contains("CREATE TABLE \"public\".\"order\" (\n  \"select\" BIGINT NOT NULL"));
}
#[test]
fn schema_rejects_injection_ambiguity_invalid_types_and_identifiers() {
    for src in [
        "import std.db", "import std.db fn main(){}", "import std.db import std.io @table(\"t\") model T{@primary id:Int}",
        "import std.db model T{@primary id:Int}","import std.db @table(t) model T{@primary id:Int}","import std.db @table(\"T\") model T{@primary id:Int}",
        "import std.db @table(\"x; drop table users;--\") model T{@primary id:Int}","import std.db @table(\"x\\\";drop\") model T{@primary id:Int}","import std.db @table(\"public.t\") model T{@primary id:Int}","import std.db @table(\"__xeo_pk_0_0\") model T{@primary id:Int}","import std.db @table(\"a\\0b\") model T{@primary id:Int}",
        "import std.db @table(\"t\") model T{@primary id:Int CamelCase:Int}","import std.db @table(\"t\") model T{@primary id:Int ctid:Int}","import std.db @table(\"t\") model T{@primary id:Int xmin:Int}","import std.db @table(\"t\") model T{@primary id:Int __xeo_ck_0_0:Int}","import std.db @table(\"t\") model T{@primary id:Int id:Int}",
        "import std.db @table(\"t\") model T{id:Int}","import std.db @table(\"t\") model T{@primary id:Int @primary other:Int}","import std.db @table(\"t\") model T{@primary id:Optional<Int>}","import std.db @table(\"t\") model T{@primary @unique id:Int}","import std.db @table(\"t\") model T{@primary id:Int @unique @index x:Int}","import std.db @table(\"t\") model T{@primary @primary id:Int}","import std.db @table(\"t\") model T{@primary id:Int @default(1) x:Int}","import std.db @table(\"t\") model T{@primary id:Int x:Int=1}",
        "import std.db @table(\"t\") model T{@primary id:Int x:Optional<Optional<Int>>}","import std.db @table(\"t\") model T{@primary id:Int x:Unit}","import std.db @table(\"t\") model T{@primary id:Int x:Any}","import std.db @table(\"t\") model T{@primary id:Int x:&Int}","import std.db @table(\"t\") model T{@primary id:Int x:Decimal}","import std.db @table(\"t\") model T{@primary id:Int x:Result<Int,Int>}",
        "import std.db type A=distinct Int type A=distinct Int @table(\"t\") model T{@primary id:A}","import std.db type A=distinct Int type B=distinct A @table(\"t\") model T{@primary id:B}","import std.db type UUID=distinct Int @table(\"t\") model T{@primary id:UUID}","import std.db type T=distinct Int @table(\"t\") model T{@primary id:T}","import std.db @table(\"t\") model T{@primary id:Int} @table(\"t\") model U{@primary id:Int}","import std.db @table(\"t\") model T{@primary id:Int} @table(\"u\") model T{@primary id:Int}",
        "import std.db @table(\"t\") model T{@primary id:Int @references(Missing.id) link:Int}","import std.db @table(\"t\") model T{@primary id:Int @references(T.missing) link:Int}","import std.db @table(\"t\") model T{@primary id:Int key:Int @references(T.key) link:Int}","import std.db @table(\"t\") model T{@primary id:Int @unique key:Optional<Int> @references(T.key) link:Int}","import std.db @table(\"t\") model T{@primary id:Int @references(T.id) link:UInt64}","import std.db type A=distinct UUID type B=distinct UUID @table(\"t\") model T{@primary id:A @references(T.id) link:B}","import std.db type A=distinct UUID @table(\"t\") model T{@primary id:A @references(T.id) link:UUID}","import std.db @table(\"t\") model T{@primary id:Int @references(\"T.id\") link:Int}","import std.db @table(\"t\") model T{@primary id:Int @references(T.id) @references(T.id) link:Int}",
    ]{assert!(db::parse_schema(src).is_err(),"invalid schema accepted: {src}");}
    let long = "x".repeat(64);
    assert!(db::parse_schema(&format!(
        "import std.db @table(\"{long}\") model T{{@primary id:Int}}"
    ))
    .is_err());
    assert!(db::parse_schema(&format!(
        "import std.db @table(\"t\") model T{{@primary {long}:Int}}"
    ))
    .is_err());
    assert!(db::parse_schema("fn main(){}").is_err());
    assert!(check("import std.io import std.db fn main(){}").is_err());
}
#[test]
fn schema_limits_fail_closed() {
    let tables = (0..33)
        .map(|i| format!("@table(\"t{i}\") model M{i}{{@primary id:Int}} "))
        .collect::<String>();
    assert!(db::parse_schema(&format!("import std.db {tables}")).is_err());
    let fields = (0..64).map(|i| format!("f{i}:Int ")).collect::<String>();
    assert!(db::parse_schema(&format!(
        "import std.db @table(\"t\") model T{{@primary id:Int {fields}}}"
    ))
    .is_err());
    let types = (0..129)
        .map(|i| format!("type X{i}=distinct Int "))
        .collect::<String>();
    assert!(db::parse_schema(&format!(
        "import std.db {types} @table(\"t\") model T{{@primary id:Int}}"
    ))
    .is_err());
}

#[test]
fn static_queries_preserve_type_positions_and_cardinality() {
    let src = r#"import std.db
       query by_identity(code: CustomerId, active: Bool) {
          SELECT email, id, reference FROM Customer WHERE active = :active AND id = :code
       }
       type CustomerId = distinct UUID
       @table("customers") model Customer {
          @primary id: CustomerId @unique email: String
          active: Bool reference: Optional<String> quota: UInt64
       }
       query list() { SELECT id, reference FROM Customer }
       query by_quota(value: UInt64) { SELECT quota FROM Customer WHERE quota = :value }
       query by_email(value: String) { SELECT id FROM Customer WHERE email = :value }
    "#;
    let schema = db::parse_schema(src).unwrap();
    let queries = schema.queries();
    assert_eq!(
        queries.iter().map(|q| q.name.as_str()).collect::<Vec<_>>(),
        ["by_email", "by_identity", "by_quota", "list"]
    );
    let q = &queries[1];
    assert_eq!(
        q.sql(),
        r#"SELECT "email", "id", "reference" FROM "public"."customers" WHERE "active" OPERATOR(pg_catalog.=) $2 AND "id" OPERATOR(pg_catalog.=) $1"#
    );
    assert_eq!(q.parameters[0].ty.nominal.as_deref(), Some("CustomerId"));
    assert_eq!(q.parameters[0].ty.scalar.postgres_oid(), 2950);
    assert_eq!(q.parameters[1].ty.scalar.postgres_oid(), 16);
    assert!(q.projection[2].nullable);
    assert!(
        q.at_most_one
            && queries[0].at_most_one
            && !queries[2].at_most_one
            && !queries[3].at_most_one
    );
    assert_eq!(queries[2].parameters[0].ty.scalar.postgres_oid(), 1700);
    assert!(schema.snapshot_json().contains("xeo-postgresql-schema-v2"));
    assert!(schema
        .snapshot_json()
        .contains("\"requires_transaction\": true"));
    assert!(schema
        .snapshot_json()
        .contains("\"execution_supported\": false"));
    assert!(!schema.ddl().contains("SELECT"));
    assert!(check(src).is_err());
}
#[test]
fn query_rejects_unchecked_sql_and_type_errors() {
    let base = r#"import std.db type Id=distinct UUID type OtherId=distinct UUID
    @table("rows") model Row { @primary id:Id x:Int8 y:Int64 label:String nullable:Optional<Int8> other:Id } "#;
    for tail in [
        "query q(x:OtherId){SELECT id FROM Row WHERE id = :x}",
        "query q(x:UUID){SELECT id FROM Row WHERE id = :x}",
        "query q(x:Int16){SELECT id FROM Row WHERE x = :x}",
        "query q(x:Int8){SELECT id FROM Row WHERE nullable = :x}",
        "query q(x:Optional<Int8>){SELECT id FROM Row WHERE x = :x}",
        "query q(x:Unit){SELECT id FROM Row WHERE x = :x}",
        "query q(x:Int8){SELECT id FROM Row}",
        "query q(x:Int8,x:Int8){SELECT id FROM Row WHERE x = :x}",
        "query q(){SELECT id FROM Row WHERE x = :x}",
        "query q(x:Int8){SELECT id FROM Row WHERE z = :x}",
        "query q(){SELECT z FROM Row}",
        "query q(){SELECT id FROM rows}",
        "query q(){SELECT * FROM Row}",
        "query q(){SELECT id,id FROM Row}",
        "query q(){SELECT id AS alias FROM Row}",
        "query q(){SELECT id FROM Row; DELETE FROM Row}",
        "query q(){SELECT id FROM Row WHERE x = 1}",
        "query q(){SELECT id FROM Row WHERE label = \"x\"}",
        "query q(x:Int8){SELECT id FROM Row WHERE x = :x OR x = :x}",
        "query q(x:Int8){SELECT id FROM Row WHERE x = :x AND x = :x}",
        "query q(x:Int8){SELECT id FROM Row WHERE x == :x}",
        "query q(){SELECT id FROM Row LIMIT 1}",
        "query q(){select id FROM Row}",
        "query Row(){SELECT id FROM Row}",
        "query Id(){SELECT id FROM Row}",
        "query q(){SELECT id FROM Row} query q(){SELECT id FROM Row}",
        "query q(){SELECT id FROM Row} fn main(){}",
        "query q(){SELECT id FROM Row JOIN Row}",
        "query q(){SELECT public.id FROM Row}",
        "query q(){SELECT id FROM \"rows\"}",
    ] {
        let src = format!("{base}{tail}");
        assert!(db::parse_schema(&src).is_err(), "accepted {src}");
    }
    // Repeated parameter can match different same-typed fields; declaration order is stable.
    let s = db::parse_schema(&format!(
        "{base}query q(p:Id){{SELECT id FROM Row WHERE id = :p AND other = :p}}"
    ))
    .unwrap();
    assert_eq!(s.queries()[0].sql().matches("$1").count(), 2);
    assert!(s.queries()[0].at_most_one);
    let s = db::parse_schema(&format!(
        "{base}query q(p:Int){{SELECT y FROM Row WHERE y = :p}}"
    ))
    .unwrap();
    assert_eq!(s.queries()[0].parameters[0].ty.name(), "Int64");
}
#[test]
fn query_limits_and_snapshot_determinism() {
    let base = "import std.db @table(\"rows\") model Row{@primary id:Int}";
    let a = db::parse_schema(&format!(
        "{base} query z(){{SELECT id FROM Row}} query a(p:Int){{SELECT id FROM Row WHERE id = :p}}"
    ))
    .unwrap();
    let b=db::parse_schema(&format!("{base} query a(p:Int64){{SELECT id FROM Row WHERE id = :p}} query z(){{SELECT id FROM Row}}")).unwrap();
    assert_eq!(a.snapshot_json(), b.snapshot_json());
    assert_eq!(a.ddl(), db::parse_schema(base).unwrap().ddl());
    let fields = (0..63).map(|i| format!(" f{i}:Int")).collect::<String>();
    let wide = format!("import std.db @table(\"wide\") model Wide{{@primary id:Int {fields}}}");
    let projection = std::iter::once("id".to_string())
        .chain((0..63).map(|i| format!("f{i}")))
        .collect::<Vec<_>>()
        .join(",");
    let sixteen_params = (0..16)
        .map(|i| format!("p{i}:Int"))
        .collect::<Vec<_>>()
        .join(",");
    let sixteen_predicates = (0..16)
        .map(|i| format!("f{i} = :p{i}"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let wide_query=db::parse_schema(&format!("{wide} query q({sixteen_params}){{SELECT {projection} FROM Wide WHERE {sixteen_predicates}}}")).unwrap();
    assert_eq!(wide_query.queries()[0].projection.len(), 64);
    assert_eq!(wide_query.queries()[0].parameters.len(), 16);
    assert_eq!(wide_query.queries()[0].predicates.len(), 16);
    assert!(db::parse_schema(&format!("{wide} query q({sixteen_params}){{SELECT {projection} FROM Wide WHERE {sixteen_predicates} AND f16 = :p0}}")).is_err());
    assert!(db::parse_schema(&format!(
        "{wide} query q(){{SELECT {projection},id FROM Wide}}"
    ))
    .is_err());
    let many = (0..65)
        .map(|i| format!("query q{i}(){{SELECT id FROM Row}} "))
        .collect::<String>();
    assert!(db::parse_schema(&format!("{base}{many}")).is_err());
    let params = (0..17)
        .map(|i| format!("p{i}:Int"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(db::parse_schema(&format!("{base}query q({params}){{SELECT id FROM Row}}")).is_err());
}
