# Phase 0.27 — compiler-typed INSERT plans and one atomic trusted-host write pair

Closed compiler-checked single-row INSERT plans extend offline PostgreSQL schemas. Optional trusted Rust libpq runtime executes exactly two separately approved INSERTs in one actual owned READ WRITE PostgreSQL transaction. **No native Xeo source write dispatch yet.** Existing brokered Xeo source applications remain read-only and reject INSERT declarations even unused. No ordinary SQL string execution, general language transaction object or production claim.

```xeo
import std.db
type CustomerId = distinct UUID
type InvoiceId = distinct UUID
@table("customers") model Customer {
    @primary id: CustomerId
    @unique email: String
    note: Optional<String>
}
@table("invoices") model Invoice {
    @primary id: InvoiceId
    @references(Customer.id) customer_id: CustomerId
    amount_cents: UInt64
    installments: UInt8
}
insert add_customer(id: CustomerId, email: String) {
    INSERT INTO Customer (id, email) VALUES (:id, :email)
}
insert add_invoice(id: InvoiceId, customer: CustomerId, amount: UInt64, installments: UInt8) {
    INSERT INTO Invoice (id, customer_id, amount_cents, installments)
    VALUES (:id, :customer, :amount, :installments)
}
```

## Closed grammar and exact typing

Contextual insert declaration, uppercase INSERT/INTO/VALUES, logical model and exact declared fields, 1..16 each parameter/field/value, distinct parameter names and distinct target columns, equal field/value counts, every declared parameter used, reuse only across exactly matching logical types. All nonnullable fields including PK bound exactly once; Optional fields omission-only (declared no-default schema would yield NULL, deployed defaults/drift not verified). Exact primitive or nominal schema scalar parameter identity, no implicit conversions, widening, optional/null/default, literal values, raw SQL strings/identifiers/expressions, RETURNING, upsert, UPDATE/DELETE, bulk or general write scope. Shared model/nominal/read-query/insert namespace; max64 combined queries+inserts, existing source/schema bounds. Plans sorted by name, preserved parameter/target order. Immutable compiler Insert type exposes getters only. SQL generated fixed, quoted public schema/table/columns and one-based declaration-order parameter slots, no input concatenation, e.g. INSERT INTO "public"."customers" ("id", "email") VALUES ($1, $2).

v3 schema snapshot when any INSERT declared; existing read query metadata present when applicable, inserts include parameters (exact nominal/scalar/storage/PG OID/width bounds/nonnullable), target field and parameter position, expected_affected_rows=1, requires_transaction=true, read_write_transaction_required=true, required_capability="Insert", execution_supported=false for source artifact. DDL unchanged, schema v1/v2 byte-identical when no INSERT. Offline xeo check and db generate recognize v3 under same physical artifact and expected hash guards, no connection, migration or execution authorized. No mutable report as runtime authority or live schema proof.

## Explicit immutable host approval

Optional libpq Rust runtime only. ApprovedWritePair::new(port, database, role, ca, &Schema, first_name, second_name) validates distinct existing ordered INSERT names, clones the exact immutable plans into private fields and validates endpoint through same secure loopback config as 0.24. No later schema or name can retarget the writes; read approval cannot be converted to write approval. Trusted host specifically authorizes scope; not yet an unforgeable Xeo source capability. Separate writer role/grants independently administered (not inferred from read permission).

write_pair(&ApprovedWritePair, &Password, first:&[TypedValue], second:&[TypedValue]) -> Result<WriteReceipt,WriteError>. BOTH lists completely checked and prepared before any network: exact arity, nominal label, scalar width/range, text encoding/NUL, UUID canonical form, nonnullable parameters, C-string values and PostgreSQL OIDs separated from static SQL. No arbitrary SQL, result callbacks or connection handles. Trusted Rust caller assigns nominal labels as in 0.24; no independent cross-application type proof. Password handling/redaction/best-effort wipe unchanged. Host process/CA path and server trusted, no hostile host sandbox claim.

## Actual atomic transaction

Same fixed loopback libpq17+ verified TLS/SCRAM/channel binding, identity/UTF8/ambient PG denial and role checks as [0.24](postgresql-runtime.md); write application_name xeo-experimental-write-pair. One fresh private owned connection, no pooling or retry. Exact BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE, tag BEGIN and INTRANS. Fixed SHOW transaction_read_only must return off, actual current_user/session_user/database match approved; elevated role flags superuser/createdb/createrole/bypassrls/replication prohibited. No audit of memberships/object ownership/effective grants/RLS; database role grants remain independent required defense.

First then Second: separate typed bound values and OIDs sent via PQexecParams, each must return PGRES_COMMAND_OK, exact INSERT 0 1 command tag, PQcmdTuples 1 and confirmed INTRANS. If first fails, no second. Wrong affected count/tag, SQL error or unexpected state fails without partial receipt. SQLSTATE categories allowlist only: unique 23505, FK 23503, CHECK 23514, NOT NULL 23502, permission 42501, Other. Unexpected count => AffectedRows. No raw server message/values. Any work failure after confirmed BEGIN requires exact successful ROLLBACK tag/IDLE before original typed error returned; otherwise separate RollbackFailed{stage} and discard. Begin failure with IDLE means no open txn; no claim rollback if unconfirmed.

Only both operations succeeded and INTRANS, exact COMMIT tag/IDLE returns receipt affected_rows=[1,1]. Any unconfirmed commit phase yields CommitUnknown, best-effort cleanup and dispose; never blindly retry, may have committed. No definite rollback or partial receipt. Error variants Approval, Preflight{stage,error}, Connect(Error), Begin, Statement{stage,reason}, RollbackFailed{stage}, CommitUnknown. Stages Begin/First/Second. Host fatal failure no outcome confirmation; real PostgreSQL transaction atomicity for database effects, not external trigger/function effects. Live schema evolution, arbitrary other writers and business invariants must be considered explicitly; no formal concurrency/transaction proof, exactly-once guarantee, multi-op/general DML scope, savepoints, isolation selection, outbox, pool, RLS, native write source execution or production readiness. Existing 0.25/0.26 read-only native broker profiles unchanged.

See [0.27 validation](../validation/milestone-0.27.md), including real PostgreSQL17.12 TLS restricted-role commit/rollback and controlled transport failures.

**0.28 status:** [Explicit native source atomic transaction](postgresql-native-transaction.md) connects the closed two-INSERT scope to a separately approved writer broker, preserving actual DB outcome even if native receipt fails. Existing read apps remain separate; general owned transaction handles, dynamic operations, typed catches, pooling and tenant isolation not yet supported.

**0.30 status:** [Owned rollback-only trusted-host write transaction](postgresql-owned-transaction.md) is a separate move-only Rust handle that irreversibly rolls back and discards on any failed operation; caught errors cannot allow a later commit. The prior native source profile is fixed-scope, not yet a general ownership-managed source transaction or in-scope catch interface.
