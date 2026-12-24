# Native verified calculation-to-version CAS (0.54 experimental)

This narrow ordinary PostgreSQL profile explicitly combines native verified calculations and optimistic version updates. The source uses `transaction db verified version plan`, a separately approved manifest `[database.verified_version_plan]`, and dedicated v14 request/response magic and v8 canonical arguments. Exact schema, ordered allowed statements, restricted role, endpoint, presented CA, source, calculation proof and argument digests are bound to the plan.

At least one actual versioned CAS UPDATE must consume a prior verified calculation output in a SET value. A literal SET and an otherwise unused calculation do not qualify. All declared one or two-input pure primitive integer calculations must be used and have a supported proved `ensures`; optional admitted predicates pass the same mandatory native precondition gate. Unchecked calculations do not qualify. Other operands remain individually checked and declared. The expected version uses the exact nominal type, with literal or prior slot as allowed by the version profile.

```xeo
fn debit(cents:UInt64)->UInt64
    requires cents>=10
    ensures result==cents-10
{
    return cents-10
}
```

The [tracked example](../examples/postgresql_native_verified_version/billing.xeo) creates an audit row, reads balance and version, computes a checked verified decrement, writes the result using CAS and reads the resulting version. The existing optimistic-version authority and live persisted marker check applies: exact primary-key and expected-version predicate, compiler-generated checked version increment, exact column update grants, no blind mutation. No tenant/outbox authority, raw SQL or implicit retries.

An excluded admitted condition reports status78 only after confirmed rollback. VersionConflictOrMissing status95, constraint failure, serialization failure and unknown transaction outcomes preserve their distinct meanings. The transaction commits only after confirmation of exact final native protocol and actual PostgreSQL commit. 

Direct dataflow from proved arithmetic into CAS is not a proof of the identity of the lookup and target row, that the expected version originated from that row, the business meaning of a field, global conservation, external writers or concurrency invariants, or correctness of the native compiler and PostgreSQL. These require stronger explicit modeling and separate validation. 
