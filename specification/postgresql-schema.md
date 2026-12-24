# Phase 0.22 — offline compiler-integrated PostgreSQL schemas

Implemented and tested in Xeo 0.22.0. Experimental schema-only compiler front end with the Xeo lexer and strict scalar/nominal type rules. Generates actual PostgreSQL initial-schema DDL and deterministic typed metadata. No Xeo executable, PostgreSQL connection, query driver, migration apply or DDL execution in Xeo. [Database integrity](database-integrity.md) remains mandatory planned runtime scope.

```xeo
import std.db
type CustomerId = distinct UUID
type InvoiceId = distinct UUID
@table("customers")
model Customer {
    @primary id: CustomerId
    @unique email: String
    active: Bool
}
@table("invoices")
model Invoice {
    @primary id: InvoiceId
    @index @references(Customer.id) customer_id: CustomerId
    amount: UInt64
    note: Optional<String>
}
```

Closed source begins import std.db; only primitive-backed distinct declarations and @table literal model definitions; no main, executable code, other imports, raw SQL, or runtime authority. Contextual model and annotations, lexer @. Physical field names exact, no implicit conversion; lowercase ASCII [a-z_][a-z0-9_]* max63, not underscore alone, reserved __xeo_ prefix; unique table/column names, reject PostgreSQL system columns ctid/xmin/xmax/cmin/cmax/tableoid and oid. Logical identifiers ASCII max63 with shared unique namespace/reserved names. Quoted identifiers (defensively escaped); no dynamic names, arbitrary annotations/defaults, string SQL. Max256KiB/8192 tokens, 128 nominals, 32 models, 64 fields per model. First-class checked Schema Rust construction private, immutable access. Nominal declaration directly wraps supported scalar only, no chains. UUID schema-only, not ordinary native value/default generation.

## Storage and nominal rules

Bool BOOLEAN, String TEXT, UUID UUID, Int canonical Int64. Int8 SMALLINT + [-128,127] check; Int16 SMALLINT, Int32 INTEGER, Int64 BIGINT; UInt8 SMALLINT [0,255], UInt16 INTEGER [0,65535], UInt32 BIGINT [0,4294967295]. UInt64 unconstrained NUMERIC + CHECK value=pg_catalog.trunc(value), 0..18446744073709551615. No fixed scale rounds before integral check. PostgreSQL stored value constraints, not protection against arbitrary external SQL implicit casts/rounding. TEXT follows PostgreSQL encoding/NUL rules; Xeo typed binder/decoder not yet present. Nominal IDs exact in compiler/snapshot even same UUID/storage type (not separate PostgreSQL domain types). NOT NULL default; explicit Optional<scalar or nominal> maps nullable, no nested Optional, aggregates/refinements/dynamic. SQL NULL accepted by nullable checks.

Exactly one nonnullable @primary per table, @unique (Optional permits multiple nulls PG default), @index nonunique. Duplicate/redundant annotations including primary+unique/index or unique+index rejected. @references(Target.field) resolves full schema incl forward/self/cyclic, target existing nonnullable primary or unique, exact scalar/nominal identity, Optional source can reference nonnull underlying exact type. No implicit conversion/inferred cascade. Explicit ON UPDATE RESTRICT ON DELETE RESTRICT NOT DEFERRABLE. Cyclic DDL supported but no promise mandatory mutually cyclic values seedable. No composite/tenant keys/RLS/advanced check support. Database enforces actual resulting value/relationship constraints only when deployed correctly.

## Deterministic DDL and artifacts

Sort models by physical table name, preserve declared field order, nominal sorted name. Fixed public schema, quoted names; generated __xeo_pk_T_F, uq/ix/ck/fk using zero-based sorted table and declaration field ordinals. Reserved prefix prevents model name collisions; external DB conflicts error, never silent replacement. BEGIN; SET LOCAL search_path = pg_catalog, pg_temp; create all tables with PK/unique/range, then indexes then ALTER FK, COMMIT. Initial schema for fresh reviewed target and separately authorized migration identity; no automatic deploy or migration diff/production safety claim. Trusted actual server/catalog.

`xeo check SCHEMA.xeo` offline no output writes/network. `xeo db generate SCHEMA.xeo` creates physical sibling build/<stem>.schema.sql, .schema.json format xeo-postgresql-schema-v1, .database.json format xeo-postgresql-artifacts-v1. Snapshot nominal declarations, exact logical type/underlying/PG storage/nullability/primary/unique/index/reference actions; integer_bounds object min/max decimal strings (no JSON imprecision), integral_check true UInt64, explicit_check true Int8/UInt8/16/32/64; null noninteger. Report compiler version, exact consumed source/optional manifest digest, DDL and schema SHA256, model/nominal counts, false execution authorization/connected/migration applied, runtime unsupported. Hashes consistency not signed live-schema attestation.

Manifest/path validation applies; database manifest extensions unsupported, existing deny manifests do not authorize DB. Schema build/run/verify/xeoc reject, even stale existing native file not executed; ordinary source db generate fails. No hidden alias or migrate/execute. Physical non-symlink build directory; complete previously generated trio regular single-link bounded files up to4MiB and exact well-formed report grammar with matching recomputed DDL/schema hashes only eligible replacement. Reject partial/mismatched/tampered/symlink/hardlink outputs; stage all and publish report last, no multi-file atomicity/hostile concurrent filesystem guarantee. DB-001 wrong source/mode, DB-002 grammar/limits, DB-003 identifiers/constraints, DB-004 unsupported type, DB-005 unknown/incompatible reference, DB-006 output guards; lexer/parser diagnostics also possible.

See [measured evidence](../validation/milestone-0.22.md) and independent actual PostgreSQL17 acceptance. Offline compiler tests and real database constraints are distinct. No runtime query/parameter binding/driver/transaction lease/TLS/pool/RLS/migrations/introspection/live-schema check/database formal proof or production assurance.

**0.23 implementation update:** [Offline compiler-typed PostgreSQL reads](postgresql-queries.md) adds a closed static SELECT query declaration, exact logical column/parameter types, immutable emitted quoted SQL with bound slots and typed result/transaction requirement metadata. Actual external PostgreSQL/libpq test proves generated artifacts and separate value binding, not a shipped Xeo connector, runtime transaction, TLS or tenant/security guarantee.

**0.24 status:** [Experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md) supports the bounded verified TLS/SCRAM read subset through Rust and libpq. Offline schema/query artifact semantics are unchanged; no Xeo application-source DB capability, mutations, pooling or tenant isolation yet.

**0.27 status:** [Compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md) supports exact approved two-INSERT transactions with tested rollback/uncertain outcomes. Native Xeo application write dispatch and general transaction capability remain unsupported. Existing read-only profiles unchanged.
