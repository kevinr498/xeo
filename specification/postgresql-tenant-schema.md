# 0.36 tenant-aware schema and role-bound PostgreSQL row-level security

The schema compiler supports a distinct **schema-only** tenant profile. Every model in a tenant unit must be explicitly marked `@tenantScoped` and have exactly one required `@tenantKey` with the same declared nominal UUID type. It is not permitted to combine tenant and global models, add a nullable or nonnominal tenant key, or make the tenant key itself the logical primary/unique/index/reference field. The shared tenant nominal is reserved for tenant-key fields; it cannot be used as an entity field or reference. Existing entity ID nominal identities stay exact.

```xeo
type TenantId = distinct UUID
type CustomerId = distinct UUID
type InvoiceId = distinct UUID

@tenantScoped @table("customers")
model Customer {
    @tenantKey tenant_id: TenantId
    @primary id: CustomerId
    @unique email: String
}

@tenantScoped @table("invoices")
model Invoice {
    @tenantKey tenant_id: TenantId
    @primary id: InvoiceId
    @references(Customer.id) @index customer_id: CustomerId
    cents: UInt64
}
```

See the [exact offline source](../examples/postgresql_tenant_schema/billing.xeo). The compiler emits deterministic tenant-first composite primary and unique keys, tenant-first indexes and composite foreign keys referencing the corresponding tenant and entity fields. The same entity ID or unique email can exist in distinct tenants, but not twice in the same tenant; a tenant A child cannot satisfy a foreign key with a tenant B-only parent. Entity and foreign-key nominal types remain exact. Referential actions are explicitly RESTRICT and nondeferrable. Snapshot v5 records per-model tenant key, physical composite keys/indexes/references and policies, explicit role convention and schema-only execution state. Prior v1–v4 artifacts for non-tenant source remain byte-identical. No implicit roles, grants or data changes are generated.

## Actual PostgreSQL policy

DDL enables and forces row-level security on each scoped table. It emits one permissive and one restrictive FOR ALL TO PUBLIC policy with identical USING and WITH CHECK predicates; the restrictive guard remains in effect if an additional permissive policy is added. Role identity is based on actual PostgreSQL CURRENT_USER, not a caller-controlled GUC: canonical tenant UUID rendered to lower-case hex without hyphens is matched to exactly `xeo_tenant_<32 lowercase hex>` using pg_catalog-qualified text operations and C collation. The tenant-role naming convention must be independently provisioned and authenticated by the database administrator. Arbitrary custom session variables do not establish this identity.

RLS only protects rows when the policy remains installed and the session role is appropriately restricted. Roles need exact least-privilege grants; no superuser, BYPASSRLS, elevated role membership, ability to SET ROLE into another tenant, DDL or broad administrative privileges. PostgreSQL privileged administrators/owners who can alter policy, unsafe stored procedures or compromised credentials remain external trust boundaries. RLS does not secure TRUNCATE or DDL by itself; application grants must exclude them. No claim of universal security or automatic role provisioning.

## Execution barrier

This release intentionally **does not** allow query/lookup/insert declarations or native execution in tenant schema units, even when they appear structurally valid. Existing generic runtime approvals reject tenant-scoped schema and cannot be converted to tenant authority. The new artifact describes the required database controls but does not prove live database compatibility or provision access.

Next release must introduce a separate tenant-bound runtime approval based on trusted tenant authorization, exactly derived role, verified current/session identity, no role membership/elevation/ownership, least-privilege grants and actual catalog policy/schema drift verification under documented trusted-administrator assumptions. Only then should native tenant operations be connected. This is actual PostgreSQL policy/constraint enforcement and a compiler-generated schema foundation, not fully implemented application tenant capabilities or production certification.
