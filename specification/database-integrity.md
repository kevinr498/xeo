# Database integrity and executable SQL boundary — mandatory design requirements

Status: **target specification, not implemented database guarantees**. Complements [native database architecture](database.md), requirements 40–60 and capability/verification rules. PostgreSQL is the reference. The database layer is part of the language/compiler and trusted modular runtime, not an optional convention. Security guarantees describe supported interfaces and documented assumptions, not immunity to every database or application vulnerability.

## SQL instructions are not strings

Ordinary application strings never become executable SQL. There is no raw SQL-string execution endpoint, unchecked interpolation, concatenation, dynamic arbitrary identifier or multi-statement escape hatch. Design direction:

```xeo
transaction db(read_only: true) {
    let customers = db.query {
        SELECT id, name, email
        FROM customers
        WHERE name = $name
    }.all()
}
```

Syntax is illustrative until grammar is specified/tested. Native parser resolves queries against a versioned schema; validates table/column/relationships, nominal identifier identity, nullability and cardinality, projection and operation/capability. Compile deterministic SQL from trusted typed IR, with PostgreSQL extended protocol Parse/Bind/Execute and separately typed bound parameter values. No user input interpreted as instructions. Dynamic sorting only statically enumerated typed column references and directions resolved to approved query shapes. Constrain any future procedure calls to approved typed signatures; the compiler does not prove the internals of external SQL routines or protect malicious DB extensions.

Acceptance: reject raw SQL string execution, concatenation/interpolation, dynamic user identifiers, unknown columns, incompatible typed/nominal values, unsupported multi-statements. Real PostgreSQL tests confirm input with SQL syntax is bound data, never executed; no string-to-SQL bypass through other ordinary language interfaces. Avoid claims of universal SQL-injection immunity: guarantees limited to supported parameterized APIs, vetted procedures, trusted compiler/runtime and DB roles; no arbitrary external SQL capability.

## Mandatory transaction ownership and cleanup

Every ordinary database operation, including read-only query, occurs in an explicit or compiler-generated scoped transaction. Autocommit outside a transaction is not an application escape hatch. Read-only scope must not mutate or acquire undeclared write privileges. Writes require a write-capable typed handle. Administrative/schema operations are separately scoped and use a distinct migration identity.

```xeo
fn createInvoice(tx: &mut Transaction<Write>, customer: CustomerId, amount: Money)
    -> Invoice throws DatabaseError
{
    return tx.insert Invoice { customerId: customer, amount: amount }
}
```

Transaction handles affine ownership-managed resources, never forgeable, duplicable, leaked across requests/scopes, or usable after commit/rollback. Specify state machine Active, RollbackOnly, Committed, RolledBack, UnknownOutcome. Commit/rollback consume appropriate state; reject double resolution and reuse. Scope manages exactly one leased DB connection; successful block commits only Active, on recoverable failure roll back before propagation to outer catch. If a PostgreSQL operation or language exception fails anywhere within a transaction, catching it inside cannot permit accidental commit; mark rollback-only before the catch. An Err or declared failed result from the transaction rolls back. Early control transfer out of the transaction without its explicit successful completion also rolls back; future syntax and type checking must distinguish it from successful completion. Only explicitly modeled and confirmed savepoint rollback can restore a valid sub-scope. Test insert customer then fail before invoice creation, including language error caught inside transaction, and confirm zero retained rows after rollback before reaching outer handler. On cancellation/deadline/network failure, cleanly resolve or discard connection; never return unresolved transaction or unverified session state to pool. Ambiguous commit outcome is typed UnknownOutcome, not falsely reported rollback or success. Fatal process-level termination cannot guarantee client-side rollback, but PostgreSQL disconnection semantics and subsequent outcome reconciliation matter. No silent retry or production DDL at startup.

## Concurrency and financial integrity

Expose typed read committed/repeatable read/serializable and read-only, explicit locking, optimistic versions, checked atomic increments/decrements and financial arithmetic, declared unique/foreign key/check/refinement constraints, deadlock/error typing, scoped deadlines, bounded retries and idempotency. Retry only explicit retry-safe operations with an enforced policy; do not replay non-idempotent payments, email, uncertain commits or external effects. Cross-tenant records protected by authorized tenant identity, tenant-key composite FKs/unique indexes, DB role and RLS/FORCE RLS where appropriate; no implicit cross-tenant admin or client-supplied tenant authority. Schema fingerprint/range and migration checks fail closed; never destructive auto-apply.

## Durable external effects

A transactional outbox records typed events, email requests, webhooks and queue messages within the same PostgreSQL transaction. Dispatch only after commit, retry with durable idempotency keys and receiver deduplication where supported; track ambiguous delivery and compensating actions. External services do not universally participate in a database transaction; do not assert atomic external effect or universal exactly-once delivery. Prohibit unmanaged external effects in retryable DB scopes. Tests use failure windows before/after commit and dispatch, duplicate redelivery, network failure and reconciliation.

## Formal properties and real evidence

Support verified conservation, nonnegative balances, valid state transitions, authorization, tenant isolation, idempotency and resource lifetime where model plus real enforcement suffice. Require explicit isolation level, concurrent transaction/external writer assumptions, schema constraints, trust boundary, and scope of proof. Never claim in-memory-only proof establishes actual DB invariant. Compiler/type validation, database constraints and RLS, guarded runtime operations, concurrency isolation, formal proof all separate and identified in report.

Implementation order:
1. Compiler-parsed model-only unit, strict nominal types/nullability, deterministic reviewable PostgreSQL DDL and schema snapshot; validate generated constraints against real temporary PostgreSQL.
2. Compile-time typed relational query grammar and trusted SQL/parameter metadata, reject unsupported queries and raw strings; actual DB syntax/type compatibility tested.
3. Secure capability-limited native PostgreSQL connection/typed protocol using established audited protocol/TLS components, actual extended-protocol parameter binding and result decoding. Explicit scoped read-only and write transactions with owned resource state and rollback handling. No real app-level execution until secure gates work. Network/role/TLS real tests.
4. Migration planner and separate elevated identity, schema drift and compatibility; no automatic destructive changes. Real schema and RLS tests, ownership, cancellation and connection cleanup; bounded pooling and fleet limits.
5. Isolation/locks/retries/outbox/idempotency + formal DB invariants with actual PostgreSQL failure/concurrency tests. Independent security review before any production assurance.

These are implementation gates, not claims of shipped support. Model/schema artifacts are not executable query/transaction runtime. A compromised credential, PostgreSQL bug, unsafe stored procedure, untrusted host or incorrect business specification remains a possible failure. Never disable security for benchmarks.

**0.22 implementation update:** [Offline PostgreSQL schema generation](postgresql-schema.md) implements strict scalar/nominal model, explicit constraints and deterministic reviewable DDL/schema/report. Actual PostgreSQL 17.12 tests validate stored-value constraints; no Xeo runtime query, typed binding, connectivity, transaction ownership, automatic migrations or tenant RLS yet.

**0.23 implementation update:** [Offline compiler-typed PostgreSQL reads](postgresql-queries.md) adds a closed static SELECT query declaration, exact logical column/parameter types, immutable emitted quoted SQL with bound slots and typed result/transaction requirement metadata. Actual external PostgreSQL/libpq test proves generated artifacts and separate value binding, not a shipped Xeo connector, runtime transaction, TLS or tenant/security guarantee.

**0.24 status:** [Experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md) supports the bounded verified TLS/SCRAM read subset through Rust and libpq. Offline schema/query artifact semantics are unchanged; no Xeo application-source DB capability, mutations, pooling or tenant isolation yet.

**0.25 status:** [Brokered native PostgreSQL integer assertion](postgresql-native-assertion.md) is a closed app-entry profile executed through an optional trusted host broker. It compiles actual native code, has a dedicated manifest, private IPC and no credentials/network/raw SQL in the child. General Xeo language query results, writes, transaction scopes, pooling, tenant isolation and standalone DB deployment remain unsupported.

**0.26 status:** [Native typed Optional result handler](postgresql-native-handler.md) passes the actual committed scalar or absence to an ordinary checked native Xeo function behind the existing broker; no host evaluator or new application authority. No general DB query expressions, writes, owned transaction scopes, pooling or tenant isolation yet.

**0.27 status:** [Compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md) supports exact approved two-INSERT transactions with tested rollback/uncertain outcomes. Native Xeo application write dispatch and general transaction capability remain unsupported. Existing read-only profiles unchanged.

**0.28 status:** [Explicit native source atomic transaction](postgresql-native-transaction.md) connects the closed two-INSERT scope to a separately approved writer broker, preserving actual DB outcome even if native receipt fails. Existing read apps remain separate; general owned transaction handles, dynamic operations, typed catches, pooling and tenant isolation not yet supported.

**0.29 status:** [Typed native rollback-before-catch](postgresql-rollback-handler.md) is a closed transaction catch bridge. A pure ordinary native typed handler receives confirmed rolled-back stage and reason only; no user retry or write, unknown/unconfirmed outcomes bypass. General catches inside a transaction and rollback-only language handles remain planned.

**0.30 status:** [Owned rollback-only trusted-host write transaction](postgresql-owned-transaction.md) is a separate move-only Rust handle that irreversibly rolls back and discards on any failed operation; caught errors cannot allow a later commit. The prior native source profile is fixed-scope, not yet a general ownership-managed source transaction or in-scope catch interface.

**0.31 status:** [Staged native inner transaction catch](postgresql-staged-transaction.md) uses actual approved owned host transactions per exact native phase; a caught confirmed second statement rollback cannot commit even if the native handler accepts it. Healthy commit requires an explicit final request and EOF. Strictly bounded experimental two-INSERT grammar; general transaction typing and effects remain planned.

**0.32 status:** [Owned serializable typed lookup and INSERT](postgresql-mixed-transaction.md) has a separately sealed compiler lookup kind, distinct mixed approval, real single verified-TLS SERIALIZABLE READ WRITE transaction, validated nominal row value and later checked dynamic INSERT binding, sticky rollback-only error state and actual statement SQLSTATE40001 detection. Native Xeo dynamic source dataflow, arbitrary mixed operation sequences, RLS, pooling and outbox remain planned.

**0.33 status:** [Native typed lookup-to-INSERT calculation](postgresql-native-mixed.md) uses actual native checked Xeo code, not a host evaluator, to compute the dynamic final parameter from the actual approved nominal integer lookup. The private broker enforces exact plan/phase/value and actual owned serializable transaction, with overflow rollback, typed statement serialization rejection and preserved commit uncertainty. General transactions/ORM, pooling, RLS and outbox remain planned.

**0.34 status:** [Generalized ordered transaction plan](postgresql-transaction-plan.md) uses a distinct immutable exact 2–16-step mixed approval and single owned serializable PostgreSQL transaction, arbitrary explicitly sequenced compiler-sealed Lookup/Insert operations, dynamic typed binding and read-your-own-write, exact step/kind indexed sticky failure and actual rollback/no retry. General native source compilation and other ORM/security milestones remain planned.

**0.35 status:** [Generalized native ordered transaction plans](postgresql-native-ordered-plan.md) compile linear 2–16 sealed approved operations with exact typed prior slots, pure ordinary native calculations and arbitrary-position scalar dynamic bound args on one actual owned serializable transaction; late native arithmetic or required lookup failure rolls all writes back. General scope control flow, tenant RLS, pooling, migration and outbox remain planned.

**0.36 status:** [Tenant-aware PostgreSQL schema and role-bound RLS](postgresql-tenant-schema.md) generates actual tenant-first composite primary/unique/FK/index constraints, ENABLE/FORCE RLS and paired USING/WITH CHECK policies tied to exact canonical tenant role rather than user GUC. Actual restricted PostgreSQL role isolation tested; legacy generic execution rejects tenant schema. Separate tenant-bound runtime/role drift validation, pooling/migrations/outbox and native tenant transaction remain planned.

**0.37 status:** [Tenant-approved runtime and actual catalog drift guard](postgresql-tenant-runtime.md) supports separately sealed v6 tenant plans and trusted-host UUID-derived role approval, verified real TLS serializable transaction, effective actual identity/grants/catalog/RLS/composite FK/index/internal trigger conditions before work, and exact tenant-key binds with rollback-only on mismatch. Native tenant execution, full data integrity proof and broader ORM controls remain planned.

**0.38 status:** [Native tenant-authorized transaction plan](postgresql-native-tenant-plan.md) reserves exact tenant authority marker at approved bind positions; native logic cannot supply/modify the UUID. Separate trusted manifest derives actual tenant role and catalog-verified owned transaction; actual same source under two roles and malicious source/manifest/SQL/drift tests pass. General application authentication, pooled connection lifecycle, migrations and outbox remain planned.

**0.39 status:** [Bounded reusable tenant pool](postgresql-tenant-pool.md) actual exclusive-per-tenant connections, bounded reservations and FIFO queue, actual idle/transport revalidation and full catalog per transaction, confirmed COMMIT-only recycle with DISCARD ALL and fixed setting/identity verification; all failed/unknown/drop/rollback leases dispose. Independent PID reuse/limits and backend loss tested. Async, rotating/fleet-wide pools, general ORM, migrations and outbox remain planned.

**0.40 status:** [Offline migration planning](postgresql-migration-plan.md) compares sealed schemas and emits deterministic review artifacts solely for supported additive nullable fields, preserving old schema/plan metadata. Actual ordinary and tenant PostgreSQL catalog and data tests passed. No live application migration path, history, or automatic DDL.

**0.41 status:** [Explicit ordinary migration and read-only status](postgresql-migration-runtime.md) recompute exact reviewed plan approval, use separate restricted migration role, verified TLS, transaction locks, exact live catalog/history and bound history append with DDL in one transaction. No automatic startup DDL, tenant migration execution or unverified production guarantee.

**0.42 status:** [Ordinary PostgreSQL application role gate](postgresql-application-role.md) checks real PostgreSQL17 role/catalog before any ordinary application statement, rejecting DDL ownership, excess grants, membership and generic use of reserved tenant roles or RLS/policy relations. Actual native and five direct host entrypoint tests pass. Dedicated tenant and migration guards remain separate; exact per-table/column SELECT/INSERT grants are not claimed.

**0.43 status:** [Tenant-aware reviewed migration](postgresql-tenant-migration.md) preserves actual FORCE RLS and compiler-exact role policies, tenant keys/constraints and triggers while applying supported additive DDL through a separate non-tenant migration owner with bound history in one transaction. Actual two-tenant data/role preservation, cross-tenant refusals and old/new approvals verified. No automatic startup DDL or rolling compatibility claim.

**0.44 status:** [Compiler-sealed transactional outbox enqueue](postgresql-outbox.md) binds a single final outbox event to approved business INSERTs in one actual owned serializable transaction, with exact live event/business table guard and unique keys. Actual before-commit invisibility, duplicate rollback and wrong-type/order/Drop failures verified. No external effect or dispatcher claim, no native or tenant outbox yet.

**0.45 status:** [Separate opted-in outbox claim and acknowledgment](postgresql-outbox-delivery.md) generates an exact delivery ledger under separate dispatcher permissions; actual claim sees only committed events, commits before returning a move-only private lease, fresh DB clock check, exact-token consuming ACK, stale/replaced/expired lease rejection and capped attempts retained. Actual concurrent claims, recovery, role drift and lock-wait freshness verified. No external effects or exactly-once claim.

**0.46 status:** [Native sealed outbox producer](postgresql-native-outbox.md) uses explicit ordinary transaction outbox plan, distinct v9 manifest/IPC, exact typed final enqueue after native business read/INSERT/checked integer work. Real duplicate and native child loss after both writes prior to commit rolled back; opted-in v8 ledger stays untouched. No external sends, native dispatcher, tenant outbox or dynamic event payload claim.

**0.47 status:** [Compiler-sealed ordinary primary-key UPDATE](postgresql-update.md) binds exact non-PK SET values and PK identity through a separate restricted host role with exact approved effective column grants. Actual one-row update, read-own-write, zero-row/unique/SQLSTATE40001 rollback-only verified, no automatic retry. Native, tenant and outbox-aware UPDATE or general optimistic concurrency remain planned.

**0.48 status:** [Native sealed UPDATE](postgresql-native-update.md) integrates exact primary-key UPDATE and checked native business dataflow through separate v10 broker and actual narrow column authorization. Native read-own-write, zero/unique failure, late trap/child loss and real 40001 rollback verified. No native optimistic version, tenant/outbox UPDATE or arbitrary expressions yet.

**0.49 status:** [Sealed optimistic version UPDATE](postgresql-version.md) requires exact typed PK+expected version, compiler-generated checked increment and persisted live marker; actual stale/missing conflict rollback, width overflow, narrow grants and SSI verified. No global monotonicity proof against privileged external writers, native/tenant/outbox CAS or auto-retry yet.

**0.50 status:** [Native version CAS](postgresql-native-version.md) binds exact expected-version nominal slots to compiler-generated checked increments through separate v11 approval and actual marker/role/catalog gate. Actual native stale/missing rollback, maximum overflow, child loss and serializable conflict verified; no implicit retry, versioned-model INSERT or generalized database proof.

The explicit 0.52 verified native plan connects a bounded pure checked-IR function proof to actual transaction execution. Its runtime input guard must admit a value before the function body runs; a rejected input can only report status 78 after confirmed rollback. This is not yet a proof of transactional state or concurrent database invariants. See [verified native plans](postgresql-native-verified.md).

0.53 adds a bounded pure verified function with up to two primitive integer inputs drawn from earlier typed slots. Independent domain proof does not establish arbitrary relationships between live database values; actual transaction rollback remains separately enforced. See [verified pairs](postgresql-native-verified-pair.md).

0.54 combines native verified calculation and versioned UPDATE in a dedicated explicit profile. A verified result must reach an actual CAS SET operand; the version type, exact target permissions and live marker remain enforced. Purity/math proof does not imply the lookup belongs to the target row, the expected version originated from that row, or correct business invariants. See [verified CAS](postgresql-native-verified-version.md).

0.55 adds a stricter explicit verified CAS profile that tests exact same physical row and logical key from earlier static typed observations. It enforces structural provenance from the assigned field and direct prior version, not mathematical sensitivity or a global DB invariant. See [strict row provenance](postgresql-native-verified-row.md).

0.56 proves the bounded mathematical conservation relation of two modeled old/new UInt64 balances by composing actual checked typed-IR affine returns. It connects those values to strict distinct-row version CAS and tests actual whole-transaction rollback. The proof is conditional on correct database snapshot, exact native and bound values, checked constraints and confirmed commit, not global live database invariants. See [verified conservation](postgresql-native-verified-conservation.md).

0.57 adds independent trusted-broker validation of actual decoded balance/version, actual CAS bind and both final balance readbacks before commit, in addition to the mathematical proof. Version increment remains generated checked CAS; it is not a final version readback. See [runtime checks](postgresql-native-verified-conservation-checked.md).

0.58 demonstrates reusable native ordinary DB execution from explicitly approved, strictly typed per-invocation external inputs bound only as values into sealed prepared statements. No input may select or alter executable SQL, query/model/column identity or connection capability. See [typed input](postgresql-native-input.md).

0.59 allows one explicitly approved external primitive integer to feed native checked arithmetic, with all other inputs host-only. The result is a typed SQL parameter and overflow rolls back the earlier transaction. See [computed input](postgresql-native-input-computed.md).

0.60 explicitly attaches mandatory pure typed-IR calculation proof to one approved native integer input. It proves the declared function on all admitted inputs, rejects excluded data through the actual native gate and confirms rollback of earlier transactional writes. See [verified external input](postgresql-native-input-verified.md).

0.61 adds two precise approved native integer inputs to mandatory binary function proof, with independent domain restrictions and actual native rejection of excluded values. Other external values remain host-only SQL parameters. See [verified pair input](postgresql-native-input-verified-pair.md).

0.63 adds the new exact relational order proof to a dedicated ordinary external-input transaction only. The actual native relational result is a sealed parameter; previous verified DB profiles still exclude new symbolic relational evidence. See [relational input](postgresql-native-input-relational.md).

0.64 demonstrates a bounded actual debit against a dynamically selected persisted versioned row. The same typed host input key is bound for all observations/mutation, an actual verified relational calculation supplies SET, and the broker independently checks the actual values/readback before committing. Explicit failure and uncertainty, no retry. See [dynamic relational debit](postgresql-native-input-relational-row.md).

0.66 experimental evidence: exact typed dynamic two-row shared-amount conservation, static approved plan and parameter bounds, independent actual runtime key/version/SET/readback and wide total checks, confirmed rollback on failure, no automatic retry. This is not general financial, tenant authorization or database correctness proof; see the 0.66 transfer profile.

0.67 experimental evidence: native read-only ordered dependent queries, exact type/cardinality and schema validation, effective mutation-grant denial, one owned actual repeatable-read snapshot and confirmed commit/child-receipt-gated CLI scalar. The trusted internal API observes values during the transaction; no broad authorization or arbitrary query/result support. See the 0.67 read profile.

0.68 experimental evidence: exact approved Optional cardinality, real zero-row decoded absence and non-null scalar presence, canonical independent tagged native representation, mandatory typed exhaustive handler, SQL/shape/transport failure distinct from absence, same read-only and commit-gated CLI semantics. See the 0.68 optional read profile.

0.69 experimental evidence: required named multi-field projections with exact order, logical type and nonnull shape, sealed record-versus-scalar read approval, canonical bounded actual row decoding/native struct ABI and explicit confirmed-commit scalar result. No nullable/list or general user authorization guarantee. See the 0.69 record read profile.

0.70 experimental evidence: exact nullable named struct fields, SQL NULL decoded only in declared Optional fields, distinct required-row missing error, explicit exhaustive nullable-field match on every return path, canonical bounded native aggregate and same read-only commit-gated scalar. No arbitrary rowset or general user authorization guarantee. See the 0.70 nullable record read profile.
