# Phase 0.28 — explicit native source atomic write transaction

Experimental source-level write dispatch extends the [0.27 host atomic write pair](postgresql-write-pair.md). A closed transaction scope compiles to a static native child whose sole database action is one exact approved two-INSERT transaction via the trusted host broker. No write outside that scope, arbitrary SQL, implicit ambient DB permissions, general multi-query transaction handle, savepoints, caught errors, retries, pooling, RLS or production guarantee yet. Existing read profiles stay separately authorized and read-only. The optional trusted host broker remains required; not a standalone DB-enabled binary.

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
fn main() {
    transaction db {
        db.insert(add_customer, CustomerId("01010101-0101-0101-0101-010101010101"), String("example@example.invalid"))
        db.insert(add_invoice, InvoiceId("02020202-0202-0202-0202-020202020202"), CustomerId("01010101-0101-0101-0101-010101010101"), UInt64(15000), UInt8(42))
    }
}
```

## Closed compiler grammar and type checks

Closed schema + INSERT declarations, no query declarations or ordinary handlers in this executable write profile. Exactly one terminal no-arg main consisting solely of transaction db { db.insert(first_name, literal constructors...); db.insert(second_name, literal constructors...); } with optional semicolons after the two calls. Exactly two distinct names in order, each a compiler-resolved closed INSERT; ordered distinct approved plans. No dynamic names/arguments, raw SQL, conditionals, multiple transaction blocks, additional statements/functions, catches or writes outside transaction. Exact typed primitive or declared nominal constructor and declared arity, no implicit conversion/widening/same-representation nominal mismatch. Integer 8/16/32/64 signed/unsigned and Int alias, Bool, String, UUID; canonical UUID lower-case hexadecimal with hyphens; String <=4096 UTF-8 bytes, no NUL, empty allowed; aggregate payload <=16 KiB. Source parser validates all literals before any database dispatch. String data, including quotes and SQL-looking content, is bound only as values. No source secrets/credentials; literal data is part of program source, not a secure secret store. Ordinary schema-only CLI and read app grammar reject this executable write profile, default CLI does not execute database apps.

## Separate explicit authorization

Optional feature libpq-enabled CLI xeo db run SOURCE.xeo --ca FILE --secret-file FILE, using strict immediate physical source-parent xeo.toml:

```toml
[security]
default = "deny"
[database.writer]
port = 55433
database = "approved_test_database"
role = "xeo_test_writer"
ca_sha256 = "<actual lowercase SHA-256>"
first = "add_customer"
second = "add_invoice"
```

Exactly ordered plans approved, no mixed read/network/console/file authority, same fixed loopback IP 127.0.0.1 and verified localhost certificate as prior broker, validated CA snapshot SHA and private effective-user-owned credential file, no group/other access. Existing PostgreSQL grants independent required defense, no implicit upgrade from read manifest and no remote/dynamic authority. Separate host trusted runtime uses ApprovedWritePair, exact immutable compiler plans and both prevalidated TypedValue lists. Manifest grants scope to this host broker invocation, not general OS capability or unforgeable language DB handle. No credentials ever enter native child.

## Native private protocol and authoritative transaction outcome

New v3 canonical plan contains exact approved host/port/database/role/CA SHA, ordered names, exact consumed source SHA, checked schema snapshot SHA and canonical typed literal arguments SHA (length-framed names, type identities and tagged values). Canonical arguments start with xeo-write-arguments-v1 followed by NUL, ordered plan names and parameter counts; fields use u32 little-endian lengths, exact logical and scalar names and tags integer0/i128 little-endian16 bytes, Bool1/one byte, Text2/UTF-8 bytes, UUID3/16 bytes. Private 0700 staging contains source/schema/arguments and derived plan files; only digest is embedded in native child. Literal data may contain sensitive information; there is no compiler secret detection, secure disk wipe or crash-cleanup promise. Never embed secrets in source. Private native request 40 bytes: magic XEOQ0003 and raw32 plan SHA; response 48 bytes XEOR0003, same raw32 plan SHA and one little-endian status qword. Native child contains only plan identity/checked protocol, no credentials or app data. Blocking directional FIFO checks, inherited fd2+ closure, no_new_privs, mandatory exact seccomp, fixed private frame I/O and polls only; no filesystem/network/subprocess capability. Broker exact full request and EOF, child still alive, then one call to trusted write_pair, no dynamic authority derived from untrusted child request. Host retains authoritative DB outcome independent of IPC acknowledgement. No automatic retry.

Exact outcome mapping: confirmed commit => native exit0; no INSERT dispatched =>83; begin failed before mutation =>84; first INSERT failed + confirmed rollback =>85; second INSERT failed + confirmed rollback =>86; rollback unconfirmed =>87; commit outcome unknown =>88. Invalid frames fail closed with native81; setup125. A failure delivering or verifying the native receipt **after DB dispatch** is separate exit89; if DB confirmed commit, explicitly report confirmed committed plus failed receipt, not rollback or safe retry. Unknown COMMIT or unconfirmed rollback remain explicitly uncertain even when child receipt delivery fails. Reject unexpected native exit, report actual known transaction outcome safely, no retry. Native child cannot falsely reinterpret the broker result, host only reports native success when confirmed DB commit and native success agree.

The owned read-write transaction is the 0.27 host API: both checked binds before connecting, verified TLS/SCRAM and role, actual BEGIN READ WRITE, first then second parameterized inserts, exact affected rows, rollback verified before returning confirmed failure, only exact confirmed COMMIT returns success. Native child awaiting response polls within fixed bounds; host IPC deadlines and child cleanup as prior read broker; synchronous libpq no guaranteed hard end-to-end wall time. No general application transaction continuation or typed catch/recovery yet. A write transaction rollback applies to transaction effects inside PostgreSQL, not arbitrary external effects. Unknown outcomes need application reconciliation/idempotency, not automatic retry; these larger features remain planned. See [actual 0.28 validation](../validation/milestone-0.28.md).

**0.29 status:** [Typed native rollback-before-catch](postgresql-rollback-handler.md) is a closed transaction catch bridge. A pure ordinary native typed handler receives confirmed rolled-back stage and reason only; no user retry or write, unknown/unconfirmed outcomes bypass. General catches inside a transaction and rollback-only language handles remain planned.
