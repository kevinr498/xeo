# Native relational verified external input (0.63 experimental)

The explicit ordinary `transaction db input relational plan` and `[database.input_relational_plan]` capability profile combines two independently approved primitive integer external native inputs (using the exact paired preload phases) with at least one mandatory checked relational affine function proved using the 0.62 exact integral clipped-domain model. The two ordered native imports must feed the relational-proved binary calculation directly, and that actual native output must reach an approved INSERT. Other declared input values stay typed host-only SQL parameters. No UPDATE, tenant, versioned CAS, outbox, dynamic SQL or hidden execution authority in this profile.

```xeo
fn debit(balance:UInt64,amount:UInt64)->UInt64
    requires balance>=amount && amount>0
    ensures result==balance-amount
{ return balance-amount }
```

The same checked typed IR of this actual native function is proved over its exact relation-filtered integer domain. The compiler refuses new relational symbolic proofs in prior DB verification profiles; this distinct explicit profile alone permits them. The source-bound canonical DB proof header xeo-db-calculation-proofs-v2 includes a relational-affine row with exact original box, normalized order predicate and deterministic feasible integral vertices, exact result extrema and proof metadata. Offline `xeo db verify-plan SOURCE.xeo` regenerates this evidence without runtime input data or database access.

v22 wire and v16 canonical argument domains bind exact source, schema, structural input signatures, ordered approved statements, proof evidence, role, endpoint and CA. Actual data values, lengths or hashes are not part of this structural digest. The strict input file validation, private canonical typed initial phases and host parameter masks of the prior profiles are preserved.

The [tracked example](../examples/postgresql_native_input_relational/billing.xeo) reads two imported integers (amount and surcharge, interpreted here as amount to debit), inserts the original invoice and performs an actual approved lookup before using the native relational calculation result for the audit INSERT. A value outside the relationship or a zero debit is rejected by the original native requires gate; status78 is confirmed only after whole transaction rollback before COMMIT. SQL constraint failures and unknown outcomes remain distinct, no automatic retry. This example does not debit an independently stored account and is not a live relational DB invariant/CAS proof.

The mathematical proof concerns the bounded checked typed-IR function over all admitted external integer values. Actual input validation, protocol isolation and PostgreSQL transaction rollback are independent runtime controls; no claim of general dynamic SQL, arbitrary concurrency or DB/backend correctness.
