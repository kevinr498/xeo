# PostgreSQL offline migration planning (0.40)

The experimental compiler supports two offline commands:

```sh
xeo db diff examples/postgresql_migration/old.xeo examples/postgresql_migration/new.xeo
xeo db plan examples/postgresql_migration/old.xeo examples/postgresql_migration/new.xeo
```

Both independently compile and validate the two input schemas. Diff reports a deterministic JSON classification and never emits SQL; a valid blocked diff exits successfully for inspection. Plan emits the same report, and for a supported nonempty migration only, emits content-addressed SQL and matching JSON under the new source's build directory. Invalid inputs fail; blocked plans fail without emitting SQL; a semantic no-op succeeds without SQL.

## Supported change

The sole supported operational change is appending unannotated nullable fields while preserving all earlier physical field positions, table set, existing fields and nominal type identities, constraints, indexes, tenant policy and existing sealed query/plan definitions. Optional integer storage receives the compiler-generated range CHECK where necessary. Both ordinary and tenant-aware schemas are supported under these restrictions. No rename inference, backfill, type conversion, drop, reordered fields, required column addition, changed index or constraints, changed policy or new table is approved here. A mixed change fails as a whole rather than emitting a partial migration.

Generated SQL is deterministic, transaction-wrapped, uses fixed search_path and compiler-derived quoted identifiers and contains only supported ALTER TABLE ADD COLUMN and required CHECK statements. Altering existing tables may take locks; validation may scan rows. No zero-downtime guarantee.

## Review and artifact integrity

The canonical report binds the old/new source, schema and DDL hashes, the SQL hash, classifications and its own plan SHA. It records that planning did not connect to a database or apply migrations. The file pair is content-addressed, created without replacing existing content, and accepts only an exact existing pair. Existing foreign, altered or partial pairs fail closed; a crash can leave a partial pair, which is not a valid plan. This assumes trusted stable local build storage; pair-level atomic publication is not claimed.

The supplied old schema is not proof of current live schema or history. This milestone does not implement live migration, automatic migration on startup, rollback generation, deployment compatibility windows, elevated identity, history tracking or connection management for migrations. Never apply unreviewed SQL. A later execution tool must revalidate the exact approved plan, live catalog, credentials and history, acquire appropriate locks, and distinguish confirmed from unknown outcomes.

## Verification

Independent tests exercised generated artifacts offline and against a real isolated PostgreSQL 17 TLS fixture. Both ordinary and tenant migration examples preserved rows, nullable new values and constraints; actual catalog matched the fresh new schema. Reapplying the same raw SQL failed atomically. Tenant old catalog approval refused changed schema and a separately compiled new approval committed a tenant-A transaction without changing tenant B. See the [milestone gate](../validation/milestone-0.40.md).
