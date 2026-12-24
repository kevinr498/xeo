# Explicit PostgreSQL migration execution (0.41)

This experimental slice adds a trusted-host CLI for approved **ordinary non-tenant** additive plans produced by the compiler. It is separate from ordinary application database authority. The optional `libpq` feature is required; Linux x86-64 and verified TLS loopback PostgreSQL 17 only. Compile with `cargo build --release --offline --locked -p xeo-cli --features libpq`.

First generate a plan using the same compiler version and review its report and SQL. A plan reviewed under 0.40 must be regenerated and reviewed under 0.41 because the compiler version is part of the canonical approval. Use its exact `plan_sha256` value when explicitly authorizing live status or application:

```sh
xeo db status old.xeo new.xeo --plan-sha256 REVIEWED_HEX \
  --migration-config migration.toml --ca ca.crt --secret-file migration-password
xeo db migrate old.xeo new.xeo --plan-sha256 REVIEWED_HEX \
  --migration-config migration.toml --ca ca.crt --secret-file migration-password
```

```toml
[database.migration]
port = 55433
database = "example"
role = "migration_owner"
ca_sha256 = "exact_lowercase_sha256_of_approved_CA"
```

Supply a protected regular single-link private password file (never a command-line password). The approved CA is fingerprint-checked, privately staged, and used for verified TLS with hostname validation, required SCRAM and channel binding. An ordinary application role without required ownership and a tenant identity are refused by the migration tool. A trusted host must not supply migration-owner credentials to application connectors; legacy ordinary connectors do not yet independently reject every owner or DDL privilege.

## Administrator prerequisites

A trusted database administrator must provision the ordinary model tables and dedicated `xeo_migrations` schema and history table. The migration role must be a standalone login with NOINHERIT, no role memberships or server elevation, owning the exact model tables and history table, not the database/schema, and no database CREATE/TEMP or schema CREATE privileges. Grant only required schema USAGE/CONNECT. Revoke inherited public TEMP/CREATE as appropriate. Do not use this role for application traffic; table ownership is powerful and PostgreSQL inherently trusts this role to alter its own tables. Trusted administrators must prevent credential theft, concurrent privileged modification and unauthorized changes to history.

The history table must be an ordinary persistent non-RLS table with exact standard column types, PK, unique plan and no extra objects, triggers, policies or grants:

```sql
CREATE SCHEMA xeo_migrations;
CREATE TABLE xeo_migrations.history (
    sequence BIGINT PRIMARY KEY,
    previous_schema_sha256 TEXT NOT NULL,
    schema_sha256 TEXT NOT NULL,
    plan_sha256 TEXT NOT NULL UNIQUE,
    sql_sha256 TEXT NOT NULL
);
```

The explicitly reviewed baseline row at sequence 0 stores the old schema snapshot SHA in both schema columns and 64 zero hex digits in both plan and SQL hash columns. Baseline creation and assignment of ownership/grants remain administrator actions, not automatic CLI behavior. Until separately governed, history is not a cryptographically immutable audit log; the owner and privileged administrator can modify it.

## Execution contract

CLI recompiles exact reviewed sources and checks canonical report/approved plan hash before connecting; runtime also recomputes both sealed schema snapshots and the compiler-generated SQL hash. A direct trusted-host Rust library caller asserts the approved plan hash; only the CLI binds it to the full canonical source report. It never loads executable SQL from editable migration artifact files. Unsupported, blocked, tenant or no-op plans are refused before connecting.

The backend begins a checked READ COMMITTED transaction, acquires a nonwaiting transaction-scoped advisory lock, obtains explicit table and history locks, verifies restricted role, exact model/catalog, enabled-event-trigger absence, exact history schema and bounded contiguous history chain. Status uses READ ONLY and ACCESS SHARE locks; it performs no alterations or history writes. It returns Ready when exact old live catalog and history head match, or AlreadyApplied only for exact latest matching digest and target catalog. Migration uses ACCESS EXCLUSIVE locks and executes only compiler-produced ALTER statements with exact server tags. After successful target catalog verification, history append uses separately bound values in the same transaction; successful commit is recognized only after exact COMMIT response and idle state. Repeated latest exact plans verify new live catalog without rerunning DDL. Stale histories, unsupported changes, role or catalog drift fail closed. No automatic retry.

Exit 0 means confirmed Ready, Applied or AlreadyApplied; exit 1 means preflight refusal or verified rollback; 87 means unconfirmed rollback; 88 means ambiguous completion. Treat 87/88 as indeterminate, reconcile separately, and never automatically retry. Connections close after each operation. Statement and lock deadlines are bounded by connection policy, not a promise of zero downtime.

## Boundaries

This is not a production migrator: no tenant-scoped apply, schema provisioning or history adoption automation, rollback plans, destructive changes, reordering, migration identity rotation, distributed locking or signed audit log. Exact catalog validation is bounded to supported ordinary schema constructs, not proof against a privileged concurrent DBA, compromised host, external writers/corrupted data or server implementation bugs. Status cannot make an independent future deployment guarantee, and a successful status does not authorize a new operation. No production schema is ever changed automatically at application startup.

See [actual independent verification](../validation/milestone-0.41.md).
