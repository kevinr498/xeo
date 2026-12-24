# Phase 0.23 — offline compiler-typed PostgreSQL read queries

Implemented and tested in Xeo 0.23.0. Extends [offline PostgreSQL models](postgresql-schema.md) with a closed compiler-parsed static SELECT subset, generating parameterized PostgreSQL SQL and typed bind/result metadata. No Xeo runtime invocation, driver, credentials, transaction execution, connection authority or raw SQL execution API. Actual test-only external libpq against isolated PostgreSQL validates generated artifacts and separately bound data, not a native Xeo connector.

```xeo
import std.db
type CustomerId = distinct UUID
@table("customers")
model Customer {
    @primary id: CustomerId
    @unique email: String
    active: Bool
    note: Optional<String>
}
query by_email(email: String) {
    SELECT id, email, note FROM Customer WHERE email = :email
}
query customer_list() {
    SELECT id, active FROM Customer
}
```

## Closed grammar

Contextual query Name(param: Scalar, ...) { SELECT field, ... FROM Model [WHERE field = :param [AND field = :param ...]] }; uppercase SELECT/FROM/WHERE/AND exact. Model logical declaration name, fields exact physical columns, unqualified. Resolve complete closed schema before/after model declarations. Query names share unique logical namespace, same ASCII <=63/reserved checks; param names unique within query. Max64 queries, 0..16 nonnullable primitive/nominal scalar parameters, 1..64 distinct projected fields, optional 1..16 equalities on distinct columns. No trailing comma/semicolon inside block, optional semicolon after. Unknown/unused params, repeated projection/predicate fields, unknown/incompatible model/field, invalid names or logical types reject. Exact nominal/primitive identity, nonnullable predicate fields, no implicit width conversion/nullable predicate ambiguity. Same declared param may repeat across distinct predicates if exact matching type. Zero-param unfiltered read; Nullable projection explicit. No literal SQL expression, OR, joins, aliases, qualified input, wildcard, dynamic identifier/text, function/operator selection, ORDER BY, LIMIT, write, raw API or executable schema code. DB-007 resolution/limits, DB-002 grammar, existing lexer errors.

## Parameterized SQL and metadata

All emitted identifiers resolved through compiler, quoted and public-schema qualified. Exact projection and predicate order; $n one-based declaration order independent of predicate order; built-in equality OPERATOR(pg_catalog.=), AND. No semicolon or runtime input. For example:
```sql
SELECT "id", "email", "note" FROM "public"."customers" WHERE "email" OPERATOR(pg_catalog.=) $1
```
Parameter metadata ordered name/position/exact logical nominal/underlying/PG storage and OID (BOOLEAN16, TEXT25, UUID2950, SMALLINT21, INTEGER23, BIGINT20, NUMERIC1700), nullable false, integer_bounds min/max decimal strings and integral:true for integer, null otherwise. Future typed binder must enforce actual logical range/nominal/UUID/encoding before separately binding, no embedded NUL truncation. OID physical type is not nominal or narrower-domain validation: e.g. PG SMALLINT accepts 256 though UInt8 must not. Actual bound text cannot become query syntax within tested external parameterized execution; no universal injection immunity outside this restricted compiler and vetted runtime. No Xeo binder yet.

## Results and required transaction

Explicit projection ordered name/position/type/nominal/underlying/storage/OID/integer bounds and nullable metadata (Optional). No implicit extra SELECT *. at_most_one only if any nonnullable PK/unique equality; otherwise many. At-most-one means 0..1, not existence. Assumes matching deployed schema and enforced constraints. No live drift validation or row ordering guarantee. Predicate field+parameter_position. Plan explicitly requires_transaction:true, read_only_transaction_required:true, required_capability:"Read", execution_supported:false. Requirements for future owned typed DB transaction and capability, not current grants or enforcement. External test harness executes generated queries via real bound PQexecParams inside explicit READ ONLY; test-only DB access not language runtime. Future decoder validates actual shape/count/types/nullability, future connection enforces actual role/RLS/isolation/schema. No native database transaction, tenant or security proof claimed.

## Artifacts

xeo check and xeo db generate remain offline; build/run/verify/xeoc reject schema-only. Queries change .schema.json format to xeo-postgresql-schema-v2, ordered queries by name, parameters/projection/predicate order retained; generated DDL unchanged for equivalent model (contains no query execution). No-query source retains exact v1 DDL/snapshot. .database.json v1 report hash binds source, SQL schema, whole snapshot and query metadata; false connected/authorized/applied. Prior valid v1/v2 artifact trio can be replaced only under existing exact prior report/hash/file guards; invalid query leaves prior set. No hidden runtime script or signed attestation. See [0.23 evidence](../validation/milestone-0.23.md).

No typed writes, native driver/TLS/auth/pooling/owned transactions, broad SQL syntax, tenant RLS, migration/real schema check or database invariants proof yet. [Database integrity requirements](database-integrity.md) remain release gates.

**0.24 status:** [Experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md) supports the bounded verified TLS/SCRAM read subset through Rust and libpq. Offline schema/query artifact semantics are unchanged; no Xeo application-source DB capability, mutations, pooling or tenant isolation yet.

**0.25 status:** [Brokered native PostgreSQL integer assertion](postgresql-native-assertion.md) is a closed app-entry profile executed through an optional trusted host broker. It compiles actual native code, has a dedicated manifest, private IPC and no credentials/network/raw SQL in the child. General Xeo language query results, writes, transaction scopes, pooling, tenant isolation and standalone DB deployment remain unsupported.

**0.27 status:** [Compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md) supports exact approved two-INSERT transactions with tested rollback/uncertain outcomes. Native Xeo application write dispatch and general transaction capability remain unsupported. Existing read-only profiles unchanged.
