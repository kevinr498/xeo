# 0.32 experimental typed lookup and owned mixed transaction

This release supports an explicit schema declaration for a mandatory, compiler-typed lookup in an approved read-write transaction. It is deliberately separate from the existing read-only `query` plan. The supported [example](../examples/postgresql_mixed_transaction/rates.xeo) declares nominal `RateId`, `InvoiceId` and `Cents`, and a closed lookup and insert:

```xeo
lookup obtain_rate(id: RateId) {
    SELECT cents FROM Rate WHERE id = :id
}
insert add_invoice(id: InvoiceId, rate: RateId, cents: Cents) {
    INSERT INTO Invoice (id, rate, cents) VALUES (:id, :rate, :cents)
}
```

The compiler requires a single nonnullable parameter, a single nonnullable projection and statically inferred at-most-one cardinality. Identifiers resolve to existing typed models/fields, SQL is generated only from the parsed declaration, and the parameter is passed separately. Lookup and ordinary Query are distinct sealed plan types without public conversion; legacy native execution profiles reject even unused lookup declarations. Schema artifact v4 lists immutable lookups with exact result OID and nominal type, `required_capability: Lookup` and read-write-transaction requirement; prior v1–v3 artifacts stay unchanged when no lookups occur. `xeo db generate` remains offline and does not execute database work.

## Trusted runtime

The optional audited-protocol libpq host integration exposes a separate `ApprovedReadInsert::new(..., schema, lookup_name, insert_name)` approval for one fixed lookup and one fixed insert, exact endpoint/role/CA. It cannot be converted from ordinary read-only or write-pair approval. `begin_read_insert` obtains one verified TLS PostgreSQL connection, issues actual `BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE`, validates server transaction state, both isolation and mode, and restricted role. A move-only `ReadInsertTransaction` enforces:

- `lookup_required(&mut self, &[TypedValue])`: one exactly typed parameter, validated actual result metadata, OID, cardinality, nullability and width; yields a typed nonnullable value preserving the logical nominal identity. Missing required row is an operation failure. No query strings or arbitrary plan names accepted during execution.
- `insert_next(&mut self, &[TypedValue])`: permitted only after successful lookup. The trusted Rust caller can compute a value from the lookup result and bind new dynamic typed data; the driver rechecks exact type identity, representability, and the authorized plan. The source-level Xeo computation and provenance of this data dependency are **not yet compiler-enforced**.
- A failed lookup, bind, out-of-order or extra operation, result decode or failed INSERT irreversibly poisons the handle, attempts rollback and discards the one connection before returning. Subsequent operations and consuming commit/rollback return the same original sticky failure/certainty; no revival. Missing row is not a successful empty lookup.
- A healthy completed lookup and exactly one successful INSERT can commit after exact PostgreSQL COMMIT acknowledgment and idle state. Consuming incomplete commit rolls back instead. A server-reported SQLSTATE 40001 during SELECT or INSERT becomes typed SerializationFailure; commit errors without sufficient certainty are conservatively CommitUnknown. No automatic retry or external effects.
- No Clone or use after consuming commit (compile-fail doctests); Drop closes the connection, not a confirmed rollback receipt.

Actual SERIALIZABLE provides PostgreSQL's isolation semantics, not application invariant proofs or assurance of read-derived provenance. A trusted host can choose any authorized well-typed insert values; general compiler-integrated native mixed transactions and dynamic source dataflow remain the next milestone. No generalized SQL, updates, deletes, pooled connections, tenant RLS, automatic migration, transactional outbox or production security certification.
