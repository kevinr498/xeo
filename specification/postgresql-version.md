# Compiler-sealed optimistic version UPDATE (0.49)

The ordinary host UPDATE profile supports explicit optimistic version comparison and compiler-generated checked increments through an opt-in version field:

```xeo
type InvoiceId = distinct UUID
type InvoiceVersion = distinct UInt64
@table("invoices")
model Invoice {
    @primary id: InvoiceId
    cents: UInt64
    @version version: InvoiceVersion
}
update revise_invoice(id: InvoiceId, expected: InvoiceVersion, cents: UInt64) {
    UPDATE Invoice SET cents=:cents WHERE id=:id AND version=:expected
}
```

A marked model has one nonnullable version field with distinct UInt64 nominal identity, not primary/unique/index/foreign/tenant field. The compiler requires exact bound primary key AND expected version predicate, prohibits direct version assignment, blind update, dynamic expressions or arbitrary executable SQL. The compiler appends the version increment `version = version OPERATOR(pg_catalog.+) 1::pg_catalog.numeric`; no caller-supplied new version. UInt64 maps to checked exact PostgreSQL NUMERIC with an integral range CHECK. At maximum version, the real database rejects a new increment and rolls back. No wrap or automatic retry.

A v10 schema snapshot represents versioned metadata; prior v9/unmarked artifacts remain unchanged. This slice does not support INSERT into versioned models (explicitly provision initial records through trusted schema setup), general read-only query declarations in version-bearing schemas, native/tenant/outbox/migration use of marked models, or blind updates in the same versioned schema. Separate nonversioned tables can still be inserted through an exact approved owned update scope; typed lookup can inspect existing version or value.

## Actual live version authority marker

The compiler-generated version width CHECK has a distinct deterministic reserved name `__xeo_version_<table ordinal>_<field ordinal>`, preserving its exact integral and range definition. Actual ordinary approval and unmarked UPDATE or dispatcher profile reject live reserved public catalog version marker inventory. Marked update approval expects the exact sorted compiler marker inventory and verifies exact shape, including the canonical CHECK definition, nullability, validated state and existing constraints/indexes/internal FK triggers for approved targets. Unmarked historical CHECK naming is unchanged. This prevents an independently compiled unmarked update plan from silently addressing a live marked model through the supported approved profile.

The marker is live catalog identity, not cryptographic authorization: privileged administrators or direct credential holders can change catalog state or execute SQL beyond Xeo's interface. Stable trusted administration remains required, and no global monotonicity proof against arbitrary external writers is claimed. The exact marker definition is verified for approved model targets; the broader inactive model inventory identifies version-marked constraints but is not a universal catalog proof.

## Owned CAS execution

Use the existing separate ApprovedUpdatePlan and owned Update step with the exact marked schema and actual effective union of approved business SET columns plus generated version column. No table-wide UPDATE, PK UPDATE, unrelated column updates or grant options. Actual same-transaction lookup, exact bound PK/version condition, UPDATE1 and one affected row required before successful next step. The actual numeric increment is checked by the persisted live width constraint. An expired expected version or absent primary key produces actual UPDATE0 and the distinct `VersionConflictOrMissing` typed failure; the interface does not falsely distinguish stale from missing without a separate lookup. All earlier writes roll back; actual concurrent PostgreSQL SQLSTATE40001 remains a separate serialization failure. Maximum increment failure is actual CHECK violation, not conflict. All failures sticky, rollback confirmed or uncertainty reported distinctly. No implicit retry, no native CAS or generalized proof yet.

The phase does not introduce auto-initialization, automatic migrations, external network access, unchecked casts, cross-tenant authorization or guarantee all historical data. See [actual validation](../validation/milestone-0.49.md).
