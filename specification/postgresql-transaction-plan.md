# 0.34 generalized bounded owned transaction plan

The earlier experimental fixed read/insert, write-pair and native closed scopes are preserved. This milestone introduces one **generalized owned trusted-host transaction engine** for 2–16 ordered compiler-sealed Lookup and Insert steps, both kinds required. The compiler already seals these plan types in schema v4; no new source syntax or artifact format is required. The same private checked lookup/insert primitives are used as before.

```rust
let plan = ApprovedTransactionPlan::new(port, db, role, ca, &schema, &[
    StepSpec::Lookup("obtain_rate"),
    StepSpec::Insert("add_invoice"),
    StepSpec::Lookup("obtain_invoice"),
    StepSpec::Insert("add_journal"),
    StepSpec::Lookup("obtain_journal"),
])?;
let mut tx = begin_transaction_plan(&plan, &password)?;
// Typed bind vectors supplied to the ordered checked operations.
// Actual lookup values can determine later dynamically bound inserts.
let rate = tx.lookup_next(&rate_params)?;
tx.insert_next(&invoice_params)?;
let invoice = tx.lookup_next(&invoice_lookup_params)?;
tx.insert_next(&journal_params)?;
let journal = tx.lookup_next(&journal_lookup_params)?;
let receipt = tx.commit()?;
```

This is the trusted Rust API, not general native Xeo application syntax. See [offline schema](../examples/postgresql_transaction_plan/ledger.xeo) and [actual test fixture](../runtime/postgres/tests/plan_live.rs), which demonstrate real checked arithmetic using actual returned nominal values rather than merely illustrative variables.

An immutable approval clones exact existing sealed plan names in order, no later parameter can specify arbitrary SQL, point to a different schema, skip operations, or add authority. Repeating a name is legal only where explicitly included in the ordered approval. The maximum is an actual enforced allocation/step bound, not a general SQL cost limit. The trusted host may choose exact typed bound values and derive from earlier results; provenance beyond type checking is not verified.

The move-only `OwnedTransactionPlan` owns one fresh verified TLS connection with actual restricted identity and SERIALIZABLE READ WRITE state. Exact next step kind and active transaction are checked before execution; the only public methods are step-specific checked type-bind APIs, immutable status/count accessors and consuming resolution. Actual lookup may read previously inserted data inside the same transaction. Each successful step increments the cursor exactly once. Receipt after confirmed COMMIT reports exact number of successful lookups and affected insert rows. The private engine does not expose SQL, a connection, credentials or a caller callback accepting arbitrary operations.

Every operation error (wrong kind, extra after end, bind type/count, decode, missing required row, SQLSTATE40001, statement error, invalid state) sets Failed/Unconfirmed first, attempts actual rollback, disposes sole connection, then reports exact original 1-based position, expected and attempted kind, typed reason and rollback certainty. Later operations and consuming commit/rollback return the same sticky failure without SQL. Incomplete consumption rolls back, and healthy exact full plan + INTRANS + actual COMMIT acknowledgment and IDLE are required for receipt. Unknown commit remains conservative distinct; no automatic retry, idempotency or automatic replay. Explicitly reusing approval for a new transaction is not automatic replay. Drop closes the connection, not a confirmed rollback receipt. Clone, use after consuming commit or rollback are compile failures.

This broadens the trusted engine rather than creating a new special-purpose native broker. Next generalized native typed IR and transaction plan approval should use this single engine. Existing narrow native profiles remain separate and unchanged. No general source-level transaction object, pooling, RLS, migration engine, external effect/outbox or data-integrity proof is supplied by this milestone.
