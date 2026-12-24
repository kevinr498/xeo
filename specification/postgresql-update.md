# Typed primary-key UPDATE in owned ordinary PostgreSQL transactions (0.47)

A dedicated compiler-sealed UPDATE declaration now supports one nonnullable primary-key equality and explicitly bound nonnullable SET fields:

```xeo
type InvoiceId = distinct UUID
@table("invoices")
model Invoice {
    @primary id: InvoiceId
    cents: UInt64
    installments: UInt8
    @unique number: UInt8
}
update revise_invoice(id: InvoiceId, cents: UInt64) {
    UPDATE Invoice SET cents=:cents WHERE id=:id
}
```

The compiler checks every logical table and field, primary-key identity, exact nominal parameter type and usage. One to 15 distinct non-PK assignments and up to 16 statically bound parameters are supported. No primary-key edits, nullable SET fields, literals/expressions, joins, raw SQL strings, multiple predicates, RETURNING, implicit casts or arbitrary dynamic identifiers. PostgreSQL SQL is generated from sealed compiler metadata with deterministic quoted identifiers, qualified equality and separately bound typed values. Schema snapshot v9 with sealed UPDATE metadata only when update declarations exist; unmarked artifacts remain unchanged. No tenant/outbox/update mixing or native/migration UPDATE approval in this release.

## Separate UPDATE authority

The optional trusted Rust host explicitly approves a 2–16-step ordinary plan with at least one Update and one other approved Lookup/Insert/Update step:

```rust
let approval = ApprovedUpdatePlan::new(
    port, database, role, ca, &schema,
    &[
        StepSpec::Lookup("obtain_invoice"),
        StepSpec::Update("revise_invoice"),
        StepSpec::Lookup("obtain_invoice"),
    ],
)?;
let mut tx = begin_update_plan(&approval, &password)?;
let old = tx.lookup_next(&lookup_args)?;
tx.update_next(&checked_update_args)?;
let current = tx.lookup_next(&lookup_args)?;
let receipt = tx.commit()?;
```

Role prerequisites preserve the existing ordinary restricted identity/ownership/network/DDL safeguards and additionally require exact effective column UPDATE grants for the union of sealed approved UPDATE SET fields. No table-wide UPDATE, PK or unrelated column/table UPDATE, grant option, DELETE, TRUNCATE, trigger or maintenance privilege, elevated/membership/schema modification authority, or live RLS/reserved tenant/outbox tables. Missing required column privilege refuses before work. The separate ordinary preexisting app approvals still refuse roles carrying UPDATE privileges. A trusted database administrator manages credentials and grants; the runtime never grants permission. Ordinary SELECT/INSERT remain subject to scoped compiled plans and PostgreSQL grants, not a claim of complete per-table authorization.

Within one actual SERIALIZABLE transaction the trusted host deterministically locks approved target tables (ACCESS SHARE for update-only or lookup-only, ROW EXCLUSIVE if INSERT approved) and checks exact actual ordinary persistent nonowner model catalog, columns, constraints, indexes, FK triggers and absence of user triggers/rules/RLS/inheritance/partition. The actual UPDATE acquires its own row lock. UPDATE-only locks require appropriate SELECT privilege. Trusted stable server/administrator and no malicious concurrent DDL are assumed.

## Transaction outcomes

The fixed extended parameter protocol executes exactly one approved UPDATE at the correct step. Success requires actual PostgreSQL `UPDATE 1`, tuples count 1 and active transaction state. Zero rows/multiple or unexpected command tags result in typed affected-row failure and rollback, never silently successful no-op. Actual SQLSTATE40001 is a distinct serialization failure. Any failed UPDATE, binding mismatch, wrong order, extra/incomplete scope or other step failure poisons the owned handle; earlier writes roll back before recoverable failure. No implicit retries, and ambiguous commit is not falsely reported as rollback or success. Receipt counts updates separately and includes entire affected rows only after confirmed COMMIT.

This is not general SQL UPDATE, distributed transaction support, native UPDATE calls, optimistic concurrency, unrestricted access to update-bearing schemas, or a proof of actual business semantics. Broader expressions/typed versions/tenant-safe updates/outbox-aware UPDATE remain planned. No production migration or arbitrary external side effect.

See [actual independent acceptance](../validation/milestone-0.47.md).
