# Ordinary PostgreSQL application authority (0.42)

The supported ordinary PostgreSQL 17 lookup/read and INSERT-only application profiles now validate the actual database role after beginning their scoped transaction and before sending application SQL. This covers the trusted Rust read, atomic write pair, owned write, owned lookup/INSERT and generalized ordered transaction entrypoints, including their supported native broker applications.

Existing verified TLS, endpoint/user identity, restriction of server-elevated attributes and checked transaction outcomes remain required. The additional fixed, private PostgreSQL catalog queries bind the approved role name as data and check:

- LOGIN with NOINHERIT and no role membership in either direction.
- No catalog-recorded ownership dependency for the current database or shared objects (including application tables, unrelated relations, routines, types, schemas and database ownership).
- No effective database CREATE/TEMP or CONNECT grant option; no schema CREATE or USAGE grant option.
- No effective UPDATE, DELETE, REFERENCES, TRIGGER, TRUNCATE, MAINTAIN or SELECT/INSERT grant options on non-system relations. No effective column UPDATE/REFERENCES or SELECT/INSERT column grant options.
- No non-system sequence USAGE, UPDATE or SELECT grant option; current supported operations do not need sequence mutation.
- No permission to SET session_replication_role, actual origin replication mode and row_security enabled.
- No reserved `xeo_tenant_` identity, no non-system relation with ENABLE/FORCE RLS or any recorded row policy. The dedicated tenant profile is required for such databases; ordinary unmarked source cannot be used to bypass the explicit tenant catalog/authority gate.

The ordinary guard rejects extra capabilities even on unrelated objects. Existing restrictions are deliberately conservative and may cause a previously configured application to stop until its role is correctly provisioned. PostgreSQL commonly grants TEMP to PUBLIC by default; a trusted database administrator must revoke this for a supported isolated application database before using the profile. Do not grant roles schema ownership, grant options, membership or unused operation privileges merely to make an application run.

The guard requires no particular SELECT/INSERT grant on a given table: if permissions necessary for an approved statement are absent, PostgreSQL rejects the statement through the existing typed failure and rollback-safe path. The ordinary profile does not yet prove exact per-table/column SELECT/INSERT privilege scope, all catalog state, or arbitrary SQL against malicious database-side computation. It does not execute arbitrary SQL strings; native code and host approval remain scoped to compiler-sealed parameterized statements. The catalog gate assumes stable trusted administration and no concurrent privileged modification during scope execution. It is not a substitute for PostgreSQL grants, privilege review, credential separation or appropriate deployment isolation.

Dedicated tenant runtime and tenant pool retain the more specific existing role/identity/RLS/catalog guard and error semantics. The separately approved migration owner path deliberately uses its own guarded ownership model, not this ordinary application guard. Neither path can be substituted for the other by passing migration or tenant credentials to ordinary application execution.

For actual tests and scope see [0.42 milestone](../validation/milestone-0.42.md).
