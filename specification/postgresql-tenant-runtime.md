# 0.37 explicit tenant-approved PostgreSQL runtime and live catalog guard

The [tenant schema](postgresql-tenant-schema.md) now permits separately sealed tenant lookup and INSERT declarations. They are not ordinary Query plans and cannot enter existing generic approval/native profiles. Version 6 tenant schema artifacts record the tenant parameter position and exact approved tenant plan metadata; prior schema-only v5 and ordinary v1–v4 artifacts remain unchanged. Supported lookups name an explicit tenant-key equality parameter and a nonnullable entity PK/unique equality parameter, with exactly one nonnullable scalar projection and at-most-one under the composite key. INSERT names and binds the tenant key, all required fields, exact nominal identities and approved column plan. No executable SQL strings.

```xeo
lookup find_customer(tenant:TenantId,id:CustomerId) {
    SELECT email FROM Customer WHERE tenant_id=:tenant AND id=:id
}
insert add_customer(tenant:TenantId,id:CustomerId,email:String) {
    INSERT INTO Customer (tenant_id,id,email) VALUES (:tenant,:id,:email)
}
```

See [exact source and fixture](../examples/postgresql_tenant_runtime/billing.xeo). Trusted host application authorization is a prerequisite, not provided by parsing a tenant UUID. The explicit trusted-host `AuthorizedTenant::new(uuid)` asserts an already authorized identity; it is not an authentication service. A separate `ApprovedTenantPlan::new(port,db,ca,&authorized_tenant,&schema,&steps)` derives the exact role name from canonical UUID and freezes the schema and ordered sealed steps. No separately supplied role or conversion from ordinary approval. `begin_tenant_plan` uses the existing real verified TLS SERIALIZABLE READ WRITE connection and returns a move-only `TenantTransactionPlan`; the trusted caller supplies only typed bind values. Each lookup and INSERT checks the mandated tenant parameter is exactly the authority UUID *before SQL*, with irreversible indexed rollback-only TenantMismatch on violation. Existing RLS still independently enforces isolation and composite foreign keys. No native tenant application, automatic tenant-context injection or user-facing authorization service yet.

## Exact supported live PostgreSQL catalog checks

Before application lookup or mutation, in that same transaction/connection, the trusted runtime verifies supported PostgreSQL 17, exact fixed search_path, effective row_security=on and session_replication_role=origin. It checks actual current and session identity, exact role/DB, LOGIN, NOINHERIT, no elevated role flags, no role membership in either direction, no application ownership, no effective DB CREATE/TEMP or schema CREATE/access to other non-system schemas. Each exact expected public table must be an ordinary persistent relation with ENABLE and FORCE RLS, no inheritance/partition, custom triggers or rules. Tables and columns have exact expected effective SELECT/INSERT grants for approved plan kinds and no mutation/DDL-related/grant-option escalation. Public relation inventory is exact.

Using fixed catalog queries with separately bound identifier values, the guard checks:

- Exact physical column order, identity, PostgreSQL type OID, typmod, nullability, default/generation state and expected collation.
- Exact paired RLS policy names, permissive/restrictive flags, command, PUBLIC roles, and both USING and WITH CHECK canonical expressions using PostgreSQL17 pg_get_expr under the fixed path. No additional policy accepted.
- Exact supported composite PK/unique/FK and checked narrow-integer constraints, PostgreSQL17 stable canonical definitions, validated/nondeferrable/inheritance metadata.
- Exact expected indexes including definitions, uniqueness/primary flags, actual validity/ready/live/immediate, no expression/partial/extra unique index.
- Exact four internal PostgreSQL referential-integrity trigger relationships per FK, referencing/referenced tables, catalog function namespace/name and event, constraint/index association, enabled origin mode, expected deferrability/attributes/args/qual/parent, no unapproved or disabled FK trigger. Checking only constraint text and convalidated would be insufficient.

Any mismatch denies application work with typed catalog failure and confirmed or unconfirmed cleanup. The engine does not repair schema, grant itself permissions, or auto-retry. Actual role elevation rejected at begin. The shared ordered transaction engine still verifies active state, exact step order and types, rollback-only on any failure, and consuming commit only after all approved steps and actual acknowledgment; unknown commit remains unknown.

## Trust boundary

This is exact supported-schema drift checking under trusted PostgreSQL, trusted administrator with stable approved schema/no concurrent DDL or privilege changes, and correctly established prior data. It is not hostile-server attestation, a proof that historic rows were never inserted using privileged bypass, a complete catalog of every possible PostgreSQL feature, arbitrary query support, or a replacement for independent security audits. Already compromised owner/admin or credentials remain outside the guarantee. Catalog response bounds are checked after synchronous libpq materialization; not a hard network or memory budget. Existing generic marked-schema rejection does not detect an intentionally unmarked description of a live tenant table. Native tenant authorization, general tenancy/administrative scopes, pooling, migrations and transactional outbox remain separate.
