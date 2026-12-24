# Verified native calculation plans (0.52 experimental)

This is a bounded ordinary, non-tenant PostgreSQL ordered plan. Only the compiler's sealed parameterized lookup and INSERT operations are permitted, with at least one of each. The exact ordered approvals in `[database.verified_plan]` bind loopback endpoint, database, ordinary restricted app role and CA SHA-256. No UPDATE, optimistic CAS, outbox, tenant scope, raw SQL, implicit retry or dynamic database authority in this profile.

Each of 1–4 declared and used pure calculation functions has one primitive integer input and output, mandatory `ensures` and optional `requires`. The compiler parses, specializes and type-checks the same function used for the native code generation, then requires exactly one supported proof for it. The proof is finite exhaustive or symbolic affine as applicable; false, unsupported, vacuous and incomplete obligations are rejected. Unused or unchecked calculations are rejected. The initial profile does not verify nominal wrappers or relational/concurrent DB invariants.

```xeo
fn double(cents:UInt64)->UInt64
    requires cents<=9223372036854775807
    ensures result==cents+cents
{
    return cents+cents
}
```

See the complete executable example in [examples/postgresql_native_verified/billing.xeo](../examples/postgresql_native_verified/billing.xeo). The offline command `xeo db verify-plan SOURCE.xeo` regenerates canonical proof evidence (header, exact source SHA-256, checked typed IR model, function proof rows), prints the digest, and never contacts PostgreSQL. The trusted optional broker also regenerates evidence internally; editable reports do not convey privileges. Dedicated v12 request/response protocol and v6 arguments bind the ordered plan, source, schema, proof evidence and exact authorized connection configuration. Older profiles retain distinct protocols.

The exact checked function executes natively in the isolated child. Every declared precondition has the same mandatory native entry gate. On an excluded input, only EOF with observed status 78 in the permitted verified calculation phase is recognized as a precondition rejection. The broker must consume rollback successfully before reporting 78. Unknown cleanup or commit outcomes remain separate; no automatic retry. A successful exact terminal frame, child EOF and confirmed PostgreSQL commit are required for success.

The proof guarantees the modeled calculation returns normally and satisfies its declared contract on admitted inputs, not that database values satisfy the precondition, that queries or application business logic are complete, or that the compiler/native code, PostgreSQL, concurrency, external writers or external effects are formally verified. Role/catalog guards and actual integration tests are separate from mathematical evidence.
