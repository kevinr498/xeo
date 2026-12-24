# Compiler-sealed transactional outbox enqueue (0.44)

This experimental ordinary non-tenant schema profile allows one optional marked outbox event model with a fixed reserved physical table and exact four fields:

```xeo
type EventId = distinct UUID
type EventKey = distinct UUID
@outbox @table("outbox_events")
model Event {
    @primary id: EventId
    @unique idempotency_key: EventKey
    topic: String
    payload: String
}
enqueue publish_invoice(id: EventId, key: EventKey, topic: String, payload: String) {
    INSERT INTO Event(id,idempotency_key,topic,payload) VALUES(:id,:key,:topic,:payload)
}
```

These are distinct nominal UUID identities, nonnullable text topic/payload and a dedicated compiler-sealed four-parameter INSERT. Marker and fixed table name must match; normal unmarked mapping to the reserved name is rejected. General INSERT, lookup and query cannot target the marked model, no foreign references in either direction, no arbitrary SQL strings, dynamic identifiers, additional fields or schema escape. Topic/payload are strings at this milestone, not a typed serialization or event schema language. Bound text is limited by existing driver preflight (65,536 bytes and no NUL). New marked schema snapshot records outbox/enqueue capabilities; unmarked snapshot artifacts remain unchanged.

## Explicit owned host scope

The optional trusted PostgreSQL host uses the existing ordered plan approval with new sealed `StepSpec::Enqueue` and consuming owned transaction:

```rust
let approval = ApprovedTransactionPlan::new(
    port, database, role, ca, &schema,
    &[StepSpec::Insert("add_invoice"), StepSpec::Enqueue("publish_invoice")],
)?;
let mut tx = begin_transaction_plan(&approval, &password)?;
tx.insert_next(&invoice_args)?;
tx.enqueue_next(&event_args)?;
let receipt = tx.commit()?;
```

The marked plan admits 2–16 operations, at least one explicit business INSERT and exactly one final enqueue; typed lookups are allowed before the enqueue. No general mutable transaction handle, explicit native Xeo outbox syntax or external dispatcher in this release. Ordinary read/pair/mixed and tenant/native/migration approvals refuse marked schemas. Generic ordinary applications also refuse a live reserved public.outbox_events relation, requiring the new explicit marked ordered profile rather than permitting an unmarked bypass. This is a conservative limitation; scoped read compatibility and tenant and migration support are future work.

The trusted role must meet existing ordinary application role prerequisites and possess only INSERT (not SELECT/UPDATE/DELETE or grant options) on the exact outbox table. Business tables use existing ordinary permission restrictions. Within the actual serializable transaction, deterministic ordered locks cover the approved target tables before application work (ROW EXCLUSIVE for INSERT, ACCESS SHARE for lookup-only). The compiler's exact live table shape is verified for outbox and approved business targets: persistent ordinary nonowner shape, columns/type/nullability/collation, constraints/indices and internal FK triggers, no RLS, inheritance, user triggers or rewrite rules. The outbox gate verifies its real primary/unique keys and exact INSERT-only table/column grants. Missing lock authority or catalog drift fails before the transaction handle is exposed. There is no arbitrary DB catalog access from normal Xeo code.

The enqueue moves the same owned connection and bound typed statement through the same transaction state as business work. Duplicate event ID or idempotency key causes actual unique constraint failure, sticky rollback-only and rollback of all uncommitted business work; no silent upsert, no automatic retry, no duplicate existing event incorrectly claimed as newly committed. A previously rolled-back key may be used in a later explicit transaction. Wrong order, nominal mismatch, incomplete/extra step or Drop aborts the scope. Confirmed receipt counts one explicit enqueue separately from business inserts and retains actual total affected rows; non-outbox receipts remain compatible. Unknown commit outcome is never reported as a confirmed rollback or success.

One approved explicit event is enqueued atomically with approved business writes. Existing data, external writers, compromised roles, privileged concurrent administration, unmodeled database objects or malicious aliases are outside this bounded guarantee; do not interpret relation locks as a general database security proof. There are no external emails, webhook calls, payment operations or dispatch credentials here. A later dispatcher must claim only committed events using its own restricted role, acknowledge by exact lease, and permit safe at-least-once recovery with consumer idempotency. No universal external atomicity or exactly-once guarantee.

See [outbox independent actual tests](../validation/milestone-0.44.md).
