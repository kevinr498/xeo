# Xeo
**Secure by design. Correct by construction.**

**Security is enforced by the language, not entrusted to the developer.** See the [security charter and adversarial release gates](specification/security-charter.md) for the normative targets, exact scope, and implementation/test/proof distinction.

Xeo is an independent, experimental native programming language. **0.86.0 is an experimental native compiler with console, bounded web profiles, finite-model formal verification, offline PostgreSQL schemas and compiler-typed queries/INSERTs, native typed Optional handlers, explicit native atomic two-INSERT transactions, typed rollback-before-catch, a trusted-host owned rollback-only transaction, staged native inner-catch rollback-only scope, owned serializable typed lookup/INSERT transactions, actual native typed read-to-write dataflow, a generalized bounded ordered trusted-host transaction plan, generalized native typed linear transaction plans, a tenant-aware schema with actual PostgreSQL RLS, a dedicated trusted-host tenant runtime with live catalog drift checks, native tenant-authorized transaction plans, a bounded reusable trusted-host tenant connection pool, deterministic offline PostgreSQL migration planning, explicit approved ordinary live migration/status, actual ordinary application role authority guard, explicit tenant-aware reviewed migration execution, compiler-sealed transactional outbox enqueue, opt-in separately authorized outbox claim/acknowledgement, a native typed transactional outbox producer, sealed typed primary-key UPDATE with exact column authority, native ordered typed UPDATE plans, compiler-sealed optimistic version updates with actual live markers, native ordered version CAS, and symbolic wide checked integer affine contract verification, and explicit verified native PostgreSQL calculation plans with up to two primitive integer operands and verified calculation-to-version-CAS dataflow with strict typed same-row provenance, and a bounded mathematical two-row conservation proof with independent runtime bind and final balance readback checks, and explicitly approved typed external transaction inputs with one or two explicitly approved native checked-integer imports with verified-input calculation profiles, and exact simple relational integer affine verification with native input integration and a runtime-checked dynamic same-row debit and exact overflow-safe sum relational verification with a dynamic two-row shared-amount transfer and independent actual balance cross-checks, and ordered read-only repeatable-read transactions with native dependent scalar calculations and a commit-gated typed result, and explicit native Optional handling for absent query rows, and ordinary typed struct projections from required multi-column queries, and explicit native Optional fields for nullable integer columns, and native fixed-length initialized typed value arrays with checked indexing, and explicitly authorized bounded native owned heap values with deterministic cleanup, and bounded inferred nonescaping local shared/exclusive loans, and an explicitly approved optional bounded native tracing collector for a concrete managed graph, and typed homogeneous managed graph payloads, and bounded deterministic heap ownership transfer across ordinary function calls, and non-consuming typed heap copy and whole-payload replacement, and bounded scalar affine heap vectors, and fail-closed native x86 executable-personality and layout hardening, and a sealed checked inherited decimal-input profile, and a sealed fixed-width secret comparison profile, and a native bounded HTML text-context escaping profile, and a native bounded loopback HTTP text query, and an actual native checked UInt64 HTTP handler, and bounded acyclic checked native handler helpers, and a native bounded typed JSON POST body profile**, not a production-ready general-purpose language. It contains the working compiler, checked integer widths, nominal distinct types, finite typed structs, algebraic enums with exhaustive matching, typed Optional/Result values, explicit generic functions and finite user-defined generic structs/enums, bounded call-scoped stack borrowing, affine scalar ownership, bounded native arena allocation, native typed exceptions, finally and bounded exceptional arena cleanup, strict capability manifests, one explicitly approved IPv4 loopback listener and a bounded native HTTP root response, compile-time HTML embedding, up to sixteen sequential accepted HTTP connections, exact three-asset HTML/CSS/JS routing, exhaustive finite typed-IR postconditions and mandatory guarded preconditions, strict PostgreSQL model, DDL and parameterized read-query artifacts, a separate host-side Rust runtime performing verified TLS parameterized read-only transactions and narrow native Xeo integer assertions and actual typed Optional result handlers via its optional broker, and a detailed specification for the larger language, native web, and PostgreSQL vision.

## Run the first program

Supported build and execution target: **Linux x86-64**. Install a Rust toolchain (tested with Rust 1.100.1), Cargo, GNU binutils (`as`, `ld`), and GNU coreutils (`sha256sum`). Python 3 is needed only for the independent acceptance harness. No external Cargo packages are required. Linux must allow no_new_privs and seccomp filter installation; startup refuses to continue if those guarantees cannot be established.

```sh
cargo build --release --offline --locked
export PATH="$PWD/target/release:$PATH"
xeo build examples/hello.xeo
./examples/build/hello
# Hello, Xeo!
xeo run examples/control.xeo
xeo run examples/nominal.xeo
xeo run examples/structs.xeo
xeo run examples/enum.xeo
xeo run examples/optional_result.xeo
xeo run examples/generic_functions.xeo
xeo run examples/generic_aggregates.xeo
xeo run examples/borrowing.xeo
xeo run examples/inferred_loans.xeo
xeo run examples/ownership.xeo
xeo run examples/arena.xeo
xeo run examples/exceptions.xeo
xeo run examples/finally.xeo
xeo run examples/exception_cleanup.xeo
xeo run examples/manifest_console/hello.xeo
```

The command line supports `xeo verify file.xeo` for declared finite proofs, `xeo check file.xeo`, `xeo build file.xeo`, `xeo run file.xeo`, output `-o path`, and `xeoc file.xeo`. The CLI is a Rust program that invokes GNU assembler and linker at build time. Generated programs are standalone static native ELF executables; no Xeo interpreter, libc or external runtime is required when running them. macOS, Windows, ARM64 and Wasm targets are not implemented.

```xeo
import std.io
fn main() {
    io.println("Hello, Xeo!")
}
```

### Try the loopback example

Build with `xeo build examples/loopback/serve.xeo`. In one local shell run `./examples/loopback/build/serve`; within its five-second poll window connect from another shell using `nc 127.0.0.1 18080` or another local TCP client. Exact payload: Hello from Xeo loopback (no newline), then exit. Linux close_range support is required; startup fails closed if the port cannot be acquired. No HTTP or public binding.

### Try the bounded HTTP example

Build `xeo build examples/http_loopback/serve.xeo` and run `./examples/http_loopback/build/serve`. Within five seconds in a second shell, run `curl --noproxy "*" http://127.0.0.1:18081/` (or a matching local HTTP client). The exact body is Hello from Xeo HTTP!; the process exits after one response. Strict request/header subset; no full browser, TLS, multi-client or public service claim.

### Try embedded HTML

Build `xeo build examples/embedded_html/serve.xeo` and run `./examples/embedded_html/build/serve`. Within five seconds connect using `curl --noproxy "*" http://127.0.0.1:18082/`. The HTML file is compiled into the executable; it needs no runtime filesystem access. The one-shot server implements only the narrow request profile, not general browser serving. Rebuild to change the asset.

### Try finite sequential serving

Build `xeo build examples/sequential_html/serve.xeo`. Run `./examples/sequential_html/build/serve`. From another local shell issue three separate `curl --noproxy "*" http://127.0.0.1:18083/` requests, without exceeding the five-second listener wait between requests. Each receives the same embedded HTML; process exits after three accepted connections. Invalid/failed clients also consume budget; not a general server.

### Try a three-asset site

Build `xeo build examples/static_site/serve.xeo`. Run `./examples/static_site/build/serve`. In another local shell issue three separate `curl --noproxy "*" http://127.0.0.1:18084/`, `curl --noproxy "*" http://127.0.0.1:18084/styles.css`, and `curl --noproxy "*" http://127.0.0.1:18084/app.js` requests promptly. Each exact asset is embedded; process exits after three accepted connections. The narrow request parser is not a general browser-compatible server.

### Try genuine finite verification

```xeo
fn half(x: UInt8) -> UInt8
    ensures result <= x && UInt16(result) * 2 <= UInt16(x)
{
    return x / 2
}
```

Run `xeo verify examples/finite_proof/verified.xeo` to check two declared obligations across 65,792 complete typed input valuations. Use `xeo build` and run the resulting native binary. Any counterexample, checked-arithmetic trap, unsupported proof obligation or budget failure rejects the build. Proof is explicitly limited to the modeled typed IR of annotated functions, not the compiler or machine code.

### Guarded conditional verification

```xeo
fn increment(x: UInt8) -> UInt8
    requires x < 255
    ensures result == x + 1
{
    return x + 1
}
```

The precondition must be total and admit at least one input; every admitted body and postcondition is verified. Every native invocation checks requires at entry; invalid inputs terminate before body. This small model does not prove caller correctness or transactions.

### Generate a strict PostgreSQL schema

```xeo
import std.db
type CustomerId = distinct UUID
@table("customers")
model Customer {
    @primary id: CustomerId
    @unique email: String
}
```

`xeo check examples/postgresql_schema/billing.xeo` validates models. `xeo db generate examples/postgresql_schema/billing.xeo` produces deterministic DDL, typed metadata, and hash-bound report under its build directory. Review the DDL separately before applying to a disposable/authorized database. Schema-only source is not executable; the offline schema generator does not connect to databases. Actual generated constraints have been validated against PostgreSQL 17.12.

### Compile a typed read query

Within a checked PostgreSQL model unit:

```xeo
query by_email(email: String) {
    SELECT id, email, note FROM Customer WHERE email = :email
}
```

Run `xeo db generate examples/postgresql_queries/billing.xeo`. The compiler emits static SQL with separately bound parameter slots, type and projection metadata and a mandatory read-only transaction requirement. No execution in offline schema mode; the separate 0.25 brokered assertion profile is documented below. The SQL artifact has been exercised via actual external libpq binding in an isolated PostgreSQL read-only transaction.

## Evidence and security

- Lexing, parsing, name resolution, concrete static types and resolved typed IR.
- Bool, immutable UTF-8 String, typed calls, let/var, conditionals, loops and checked signed/unsigned integers (8, 16, 32, 64 bits); explicit checked conversions and nominal distinct types with explicit construction and unwrap.
- Finite typed structs, named fields, static value copies, nested reads and caller-owned aggregate returns; no user-exposed pointers, field mutation or heap allocation.
- Finite tagged enums, typed payload matching and exhaustiveness checking; no raw union/unchecked tag access.
- Built-in closed Optional<T> and Result<T,E> instances support typed absence/error values, with exhaustive matching and no null or unchecked extraction.
- Explicit user-defined generic functions specialize into closed concrete typed bodies with static validation and deterministic expansion limits. No type erasure, inferred generic arguments or traits yet.
- Generic structs and enums use explicit concrete types, exact identities, finite physical layouts, recursive-cycle rejection and the existing native copy ABI. No heap allocation or generic ownership yet.
- Shared and exclusive reference parameters permit direct whole-local call borrows, exact typed dereferences and checked exclusive updates. Overlapping argument loans and reference escape are rejected; general ownership, heap and regions remain planned.
- Explicit affine Owned<T> scalar wrappers support consuming by-value moves, conservative branch/loop availability and reinitialization. Ordinary values remain copyable; no heap ownership or resource destructors yet.
- ArenaBox<T> owns a real compiler-private scalar cell in a 128-slot native arena, with automatic scope/return release, explicit extraction/drop and runtime integrity/exhaustion checks. No general OS heap or new syscall permissions.
- Typed recoverable throws, throw, try and catch compile to tagged native control flow with static handled/propagated effects. Native finally executes once on supported ordinary, return and recoverable error paths, preserving the pending completion. Local affine and arena owners can now coexist with recoverable errors under conservative scope/whole-expression constraints, with actual abandoned arena scope release. Reference parameters and affine signatures remain excluded in exception mode.
- Explicit std.io authorization for inherited stdout. No arbitrary FFI, general dynamic values or user pointers in this subset.
- Console profile: no_new_privs and seccomp before ordinary main; only exit or fd1 write plus exit. Listener profile: trusted standard-fd checks, inherited fd3+ closure, fixed IPv4 loopback bind/listen before mandatory seccomp, exact poll/accept4/sendto/exit only. See [loopback listener](specification/loopback-listener.md). Manifest approval and source import are both required for network use; unused grant does not bind. Unsupported imports and settings fail closed. Canonical policy evidence is embedded in the executable. No arbitrary networking, file access or general operating-system security claim.
- Bounded loopback HTTP profile: strict root GET only, 4096-byte request ceiling, fixed UTF-8 response, bounded partial I/O, exact kernel syscall/argument constraints and protocol-specific fingerprint. See [HTTP semantics](specification/http-loopback.md).
- Embedded HTML: a single 1–16KiB UTF-8 literal sibling file read during compilation, checked path and exact digest, read-only native response, no runtime file access. See [embedded HTML](specification/embedded-html.md).
- Sequential embedded HTML: literal accepted count1–16, exact fd4 closure and scratch/state reset between clients, bounded per-client and total attempts, first failure reported. See [sequential serving](specification/sequential-html.md).
- Three-asset site: explicit sibling HTML/CSS/JS, exact routes/MIME, deterministic executable-bound asset manifest and read-only bytes, bounded lifecycle. See [embedded site](specification/embedded-site.md).
- Exhaustive postconditions: restricted pure finite Bool/Int8/UInt8 functions, exact checked arithmetic, actual domain counts and counterexamples, deterministic resource limits; no SMT or machine-code proof. See [finite postconditions](specification/finite-postconditions.md).
- Guarded finite preconditions: actual native gate for each call, reject false before body, no vacuous theorem, complete admitted/excluded counts. See [finite preconditions](specification/finite-preconditions.md).
- Offline PostgreSQL schema: exact nominal scalar/UUID identity, explicit nullability, primary/unique/index/FK and integer constraints, deterministic transaction-wrapped DDL and hash-bound artifacts. See [schema generation](specification/postgresql-schema.md).
- Offline read queries: exact nominal parameter identity, compile-time SELECT, explicit projections, parameter slots and OIDs; requires read-only transaction metadata and no execution support. See [typed queries](specification/postgresql-queries.md).
- Actual Linux kernel denial probes passed; the scope is precisely described in the [bootstrap reference](specification/bootstrap.md) and [threat model](specification/security.md).
- Every generated executable has adjacent security, verification, component inventory and provenance JSON reports tied to its SHA-256. No SMT verification has been performed; no signed attestations or standards-compliant SBOM are claimed yet.

## Verify locally

```sh
cargo test --offline --locked
cargo build --release --offline --locked
python3 validation/acceptance.py --compiler target/release/xeo --report validation/results/acceptance.json
python3 validation/numeric_acceptance.py --compiler target/release/xeo --report validation/results/numeric.json
python3 validation/struct_acceptance.py --compiler target/release/xeo --report validation/results/structs.json
python3 validation/enum_acceptance.py --compiler target/release/xeo --report validation/results/enum.json
python3 validation/optional_acceptance.py --compiler target/release/xeo --report validation/results/optional.json
python3 validation/generic_acceptance.py --compiler target/release/xeo --report validation/results/generic.json
python3 validation/generic_aggregate_acceptance.py --compiler target/release/xeo --report validation/results/generic-aggregate.json
python3 validation/stack_borrow_acceptance.py --compiler target/release/xeo --report validation/results/stack-borrow.json
python3 validation/ownership_acceptance.py --compiler target/release/xeo --report validation/results/ownership.json
python3 validation/arena_acceptance.py --compiler target/release/xeo --report validation/results/arena.json
python3 validation/exception_acceptance.py --compiler target/release/xeo --report validation/results/exceptions.json
python3 validation/finally_acceptance.py --compiler target/release/xeo --report validation/results/finally.json
python3 validation/exception_cleanup_acceptance.py --compiler target/release/xeo --report validation/results/exception-cleanup.json
python3 validation/manifest_acceptance.py --compiler target/release/xeo --report validation/results/manifest.json
python3 validation/listener_acceptance.py --compiler target/release/xeo --report validation/results/listener.json
python3 validation/http_acceptance.py --compiler target/release/xeo --report validation/results/http.json
python3 validation/embedded_html_acceptance.py --compiler target/release/xeo --report validation/results/embedded-html.json
python3 validation/sequential_html_acceptance.py --compiler target/release/xeo --report validation/results/sequential-html.json
python3 validation/static_site_acceptance.py --compiler target/release/xeo --report validation/results/static-site.json
python3 validation/finite_proof_acceptance.py --compiler target/release/xeo --report validation/results/finite-proof.json
python3 validation/finite_requires_acceptance.py --compiler target/release/xeo --report validation/results/finite-requires.json
# Real PostgreSQL acceptance requires explicitly provisioned disposable local fixtures; see validation/milestone-0.22.md and validation/milestone-0.24.md.
```

See [the current verified milestone report](validation/milestone-0.51.md), [native CAS](validation/milestone-0.50.md), [host version CAS](validation/milestone-0.49.md), [native UPDATE](validation/milestone-0.48.md), [host typed UPDATE](validation/milestone-0.47.md), [native outbox](validation/milestone-0.46.md), [outbox delivery ledger](validation/milestone-0.45.md), [transactional outbox](validation/milestone-0.44.md), [tenant migrations](validation/milestone-0.43.md), [ordinary application role guard](validation/milestone-0.42.md), [explicit migration runtime](validation/milestone-0.41.md), [offline migration planning](validation/milestone-0.40.md), [tenant pool](validation/milestone-0.39.md), [native tenant plan](validation/milestone-0.38.md), [tenant-approved runtime](validation/milestone-0.37.md), [tenant-aware schema](validation/milestone-0.36.md), [general native transaction plan](validation/milestone-0.35.md), [general owned transaction plan](validation/milestone-0.34.md), [native typed database dataflow](validation/milestone-0.33.md), [owned serializable mixed transaction](validation/milestone-0.32.md), [staged native transaction](validation/milestone-0.31.md), [owned transaction](validation/milestone-0.30.md), [typed rollback catch](validation/milestone-0.29.md), [native atomic transaction](validation/milestone-0.28.md), [host atomic transaction](validation/milestone-0.27.md), [typed native handler](validation/milestone-0.26.md), [brokered native assertion](validation/milestone-0.25.md), [trusted-host read foundation](validation/milestone-0.24.md), [offline typed queries](validation/milestone-0.23.md), [typed schema generation](validation/milestone-0.22.md), [guarded preconditions](validation/milestone-0.21.md), [finite postconditions](validation/milestone-0.20.md), [embedded site](validation/milestone-0.19.md), [sequential HTML](validation/milestone-0.18.md), [embedded HTML](validation/milestone-0.17.md), [bounded HTTP](validation/milestone-0.16.md), [one-shot TCP listener](validation/milestone-0.15.md), [console manifest](validation/milestone-0.14.md), [exceptional cleanup](validation/milestone-0.13.md), [native finally](validation/milestone-0.12.md), [typed exceptions](validation/milestone-0.11.md), [bounded arena](validation/milestone-0.10.md), [affine ownership](validation/milestone-0.9.md), [stack borrowing](validation/milestone-0.8.md), [generic aggregates](validation/milestone-0.7.md), [generic functions](validation/milestone-0.6.md), [Optional/Result](validation/milestone-0.5.md), [tagged enums](validation/milestone-0.4.md), [typed structs](validation/milestone-0.3.md), [numeric/nominal release](validation/milestone-0.2.md), [the original bootstrap report](validation/milestone-0.1.md), [the complete specification index](specification/README.md), [roadmap and feature matrix](specification/roadmap.md), and [all 60 requirements checkpoints](requirements/acceptance-map.md).

### Next engineering gates

Follow the [public roadmap](ROADMAP.md) for milestone gates and current status.

General aggregate ownership/regions and heap storage, generic constraints and inference, general exception-safe ownership and broader effect inference, broader capability manifests and enforcement, and real contract verification must be built and soundly tested. Native web static serving follows the minimum security foundation; PostgreSQL drivers, typed queries, migrations, and isolation follow staged actual-database tests. The specifications are commitments and designs, not claims that the broader language is implemented.

Apache-2.0 source license. A public source repository does not imply a stable production release, published namespace registration, or trademark clearance.

**Database direction (planned):** No executable SQL strings in normal code, compiler-parsed queries with separately bound PostgreSQL parameters, mandatory typed transaction scopes (including reads), rollback-only state and owned transaction leases, RLS and scoped roles, bounded pools and transactional outbox. See [database integrity design](specification/database-integrity.md). Implemented: offline models/schema and closed typed SELECT/INSERT plans, trusted-host read and write pair, native integer assertion and typed Optional result handler, explicit native two-INSERT scope and confirmed-rollback typed native catch bridge, owned trusted-host rollback-only handle, staged native inner catch that cannot commit a poisoned scope, a separate trusted-host serializable lookup/INSERT transaction, actual native typed read-to-write bound parameter computation, an ordered 2–16 operation trusted-host runtime, a generalized native typed linear plan with dynamic bound lookup/INSERT arguments, and an offline tenant-aware composite schema/RLS profile. General application database integration remains planned.

### Trusted-host PostgreSQL read foundation (0.24)

The optional Rust crate `xeo-postgres` supports narrowly scoped, verified TLS/SCRAM PostgreSQL reads using compiler-checked plans and separate bound parameters. It opens a fresh read-only transaction for each read and validates typed results before committing. This host library powers the limited 0.25 brokered native source profile below. General database calls from ordinary Xeo programs remain unsupported. Generated Xeo executables remain unchanged and independent of libpq. Requires Linux libpq 17+ when enabled. This read API cannot write; the separate 0.27 host write pair is described below. No pooling, tenant isolation or production database readiness. See [implementation and boundaries](specification/postgresql-runtime.md) and [actual tests](validation/milestone-0.24.md).

### First native database application (0.25)

The optional broker can compile a closed Xeo schema, typed query and sole db.expectOne assertion into transient native machine code. The sandboxed child asks the trusted host broker for one exact checked integer SELECT through private pipes; it has no database credentials, network or filesystem authority. The broker confirms the result in a verified TLS read-only transaction and the native child checks the integer. No arbitrary query, executable SQL string, writes or general language database functions. Requires a separately approved local database, manifest, CA and secret file, Linux x86-64 and optional libpq CLI. See [exact grammar, manifest, execution and constraints](specification/postgresql-native-assertion.md). Not yet a standalone DB-enabled application binary.

### Native typed query result (0.26)

A closed DB app may call db.applyOne with an exact typed query argument and ordinary checked handler taking Optional of the exact projected integer type. The real committed row becomes Some(value), no row becomes None, and database error stops before the handler. Native typed arithmetic, locals, branches and exhaustive match decide a Bool outcome under the same pipe-only seccomp boundary. No host evaluator or raw SQL. See [typed result handler](specification/postgresql-native-handler.md). General DB expressions and writable transactions remain planned.

### Atomic trusted-host write pair (0.27)

The compiler now parses closed named INSERT plans using exact scalar/nominal types and fixed bound parameters. The optional Rust write API freezes exactly two approved plans, validates both value sets, executes both inside one actual verified TLS READ WRITE transaction, and returns a receipt only after confirmed COMMIT. If either fails, both are rolled back before the original stage error is returned, or a distinct unconfirmed rollback/unknown commit failure is returned without retry. See [atomic writes](specification/postgresql-write-pair.md). The 0.28 restricted native source transaction below uses this host write API; general owned transaction scopes are still planned.

### Native explicit atomic transaction (0.28)

A closed Xeo application can now declare a transaction db block containing exactly two typed INSERT calls. A separate writer manifest authorizes the exact ordered plans. The generated native sandboxed child dispatches one prechecked plan through the trusted broker; no writes outside the transaction or arbitrary SQL. Actual PostgreSQL confirms commit or rollback, and unknown outcomes stay distinct. Losing the native receipt after commit does not imply the database rolled back, and no retry is automatic. See [native transaction grammar, capabilities and outcome codes](specification/postgresql-native-transaction.md). General transaction objects, dynamic arguments, exception handling inside a transaction, pooling and production readiness remain planned.

### Typed rollback-before-catch (0.29)

A closed native transaction may now be wrapped with try transaction db and catch DbRollback routing to a pure compiler-checked ordinary native Xeo handler. The handler receives exact typed First/Second stage and one of seven allowlisted database failure reasons, only after confirmed rollback. A handled rollback is distinct nonzero status90, never committed success; unknown commit, unconfirmed rollback and successful commit bypass the handler. The host preserves actual database outcome even if native receipt fails. See [typed rollback handler](specification/postgresql-rollback-handler.md) for the exact grammar and tested limits. General exception-controlled transaction handles and catches within the transaction remain planned.

### Owned rollback-only transactions (0.30)

The optional Rust host now exposes a move-only WriteTransaction that consumes its handle on commit or rollback. Any post-BEGIN error, including incorrect operation parameters, makes it permanently rollback-only. Actual rollback is attempted and its connection discarded before returning the error; even a caller that catches it cannot reconnect, insert again or commit partial work. Only two successful approved ordered INSERTs can commit. The Xeo-language general transaction handle remains a later milestone. See [owned transaction API and guarantees](specification/postgresql-owned-transaction.md).

### Staged native inner transaction catch (0.31)

The tightly scoped two-INSERT native source profile can catch a confirmed error from its second statement *inside* the transaction. The private phase broker uses the real owned PostgreSQL handle; a handled error requests final scope commit, but the poisoned handle refuses it without sending COMMIT. Only a healthy pair with explicit final commit request can commit. A lost native process before commit triggers rollback; post-dispatch receipt loss preserves actual database outcome. See [precise semantics and limits](specification/postgresql-staged-transaction.md). No general transaction object, dynamic operations, or production claim.

### Owned serializable lookup and mutation (0.32)

A distinct compiler-parsed `lookup` declaration produces a sealed scalar lookup requiring a separately approved read-write transaction, not an ambient read capability. The trusted Rust runtime uses one real PostgreSQL SERIALIZABLE READ WRITE transaction for a typed required lookup and a later dynamically bound INSERT. Missing/invalid rows, wrong nominal types, misordering and statement errors irreversibly poison the handle. Actual SQLSTATE 40001 is distinguished when returned by the statements, and uncertain COMMIT remains uncertain. See [supported types and guarantees](specification/postgresql-mixed-transaction.md). The next step is native source-level dataflow; general ORM/security certification remains planned.

### Native typed database calculation (0.33)

A checked ordinary native Xeo function receives the actual nominal integer from the approved PostgreSQL lookup and computes the final typed INSERT parameter inside the same real SERIALIZABLE transaction. The host checks its exact binding type but never evaluates the calculation. A native arithmetic trap rolls back rather than inserting or committing; actual statement serialization rejection and unknown commit remain distinct. See [exact narrow source profile and protocol](specification/postgresql-native-mixed.md). General transaction sequencing remains planned.

### Generalized ordered transaction plan (0.34)

The trusted runtime now accepts immutable approval of 2–16 ordered compiler-sealed lookup and INSERT operations in one real serializable connection, including repeated lookups and reading previously inserted rows. Every failed or misordered operation poisons the entire scope with an exact step index, confirmed or unconfirmed rollback, and refuses subsequent commit. See [general plan semantics](specification/postgresql-transaction-plan.md). Native generalized transaction compilation is next; no new source grammar is claimed.

### Generalized native transaction plan (0.35)

Native Xeo compiles a linear `transaction db plan` using up to sixteen exactly authorized lookup/INSERT operations, immutable typed slots and reusable checked pure native calculations. Dynamic parameters can originate in prior actual query results and bind at arbitrary positions, including later lookup keys. One actual owned serializable transaction supports dependent writes and reading its own uncommitted rows; a late native trap or missing lookup rolls back all previous writes. See [exact source semantics, protocol and limits](specification/postgresql-native-ordered-plan.md). Broader transaction control flow, RLS, pooling, migration engine and outbox remain planned.

### Tenant-aware PostgreSQL schema and RLS (0.36)

Explicit scoped models generate tenant-first keys, unique constraints, indexes and foreign keys, paired role-bound RLS USING/WITH CHECK policies and FORCE RLS. The role is derived from the canonical tenant UUID, never an arbitrary user-supplied session variable. Actual separate PostgreSQL tenant roles verify reads, write restrictions, per-tenant uniqueness and foreign keys; prior generic execution is deliberately denied for tenant models until distinct tenant-bound runtime approval and live drift verification are implemented. See [tenant schema guarantees and boundaries](specification/postgresql-tenant-schema.md).

### Tenant-approved PostgreSQL transaction runtime (0.37)

A separately approved tenant UUID derives the verified restricted PostgreSQL role rather than accepting an arbitrary session tenant. Before application work, the actual live catalog must match approved table/column/grant/policy/constraint/index and internal FK trigger expectations. Each tenant lookup and INSERT independently validates the exact bound tenant UUID. Drift or operation failure denies work or irreversibly rolls back the scope; no automatic repair or retry. See [implemented guard and trust boundaries](specification/postgresql-tenant-runtime.md). Dedicated native tenant source execution remains planned.

### Native tenant-authorized transaction plan (0.38)

The bounded native ordered plan accepts `transaction db tenant plan` with mandatory `authorizedTenant` only at sealed tenant binding positions. The trusted broker derives the real role from its manifest authorization, injects tenant UUID parameters itself and performs the live catalog guard before application work. Native code cannot supply or override tenant authority. The same source under distinct tenant roles sees their own committed values and computes tenant-specific bound writes. See [source grammar, protocol and boundaries](specification/postgresql-native-tenant-plan.md). User authentication, general tenant administration, and pooling remain planned.

### Bounded reusable PostgreSQL tenant pool (0.39)

The optional trusted host can pool actual PostgreSQL connections per exact tenant and plan, with lazy bounded reserves, FIFO waiting, idle/lifetime expiry, exclusive owned leases and shutdown. Each lease rechecks transport identity, begins a new serializable transaction and reruns tenant catalog verification. Only confirmed commit after exact DISCARD ALL, idle and fixed settings checks may recycle; failed/uncertain or unresolved transactions dispose. Known committed receipt remains committed even if recycle fails. See [implemented local pool and boundaries](specification/postgresql-tenant-pool.md). Async and fleet-wide management remain planned.

### Offline safe migration planning (0.40)

Use `xeo db diff OLD.xeo NEW.xeo` and `xeo db plan OLD.xeo NEW.xeo` to classify schema changes and emit deterministic, reviewable additive SQL only for supported appended nullable fields. Changes that require destructive, ambiguous, or unsupported operations block the whole plan. Verified against isolated actual ordinary and tenant PostgreSQL schemas. No live apply or migration history in this release. See [migration planning](specification/postgresql-migration-plan.md).

### Explicit reviewed PostgreSQL migration and status (0.41)

The optional trusted-host CLI adds `xeo db status` and `xeo db migrate` for an exact reviewed ordinary additive plan, a separate restricted migration role and verified TLS. Actual live catalog, history and locks are validated before execution; target catalog and bound history append are verified inside the same transaction. Read-only status and exact latest replay never execute DDL. See [configuration, scope and limitations](specification/postgresql-migration-runtime.md). Tenant live apply and production deployment remain unsupported.

### Ordinary application role authority guard (0.42)

All five ordinary PostgreSQL read/lookup/INSERT execution paths check live role capabilities before application SQL. Extra ownership, membership, DDL or unneeded mutation authority, grant options, reserved tenant role and live RLS/policy-bearing databases are refused. Dedicated tenant and migration modes retain separate gates. See [role guard and deployment requirements](specification/postgresql-application-role.md).

### Explicit tenant-aware migration while preserving FORCE RLS (0.43)

The same reviewed migration/status flow now supports tenant-scoped additive plans without disabling policies or altering grants. A separate non-tenant owner verifies the exact old/new tenant catalog and commits DDL with bound history. Actual two-tenant preservation and new/old application schema checks passed. See [tenant migration](specification/postgresql-tenant-migration.md).

### Compiler-sealed transactional outbox enqueue (0.44)

Marked ordinary schemas support a dedicated typed final enqueue in an exact approved owned transaction alongside business INSERTs. Actual event and business table catalog locks and exact shape checks run first. Both writes become visible together only after the database commits; duplicate event IDs or idempotency keys cause sticky rollback. No external delivery or native dispatcher yet. See [outbox scope](specification/postgresql-outbox.md).

### Separate outbox delivery claim and acknowledgement (0.45)

An opt-in generated delivery ledger and distinct scoped dispatcher role allow actual committed event claims, expiring private tokens, bounded attempts and checked consuming acknowledgement. Concurrent claims, expiry recovery, role denial and immutable event handling verified against real PostgreSQL. No external dispatch or exactly-once claim. See [delivery ledger and workflow](specification/postgresql-outbox-delivery.md).

### Native sealed transactional outbox producer (0.46)

The explicit `transaction db outbox plan` profile compiles actual native business lookup/INSERT calculations and mandatory typed final enqueue. Separate manifest and v9 broker bind exact authority, typed data and ordered plan. Real native duplicate rollback and child loss after both statements verified before commit. Opted-in delivery schema remains producer-only. See [native outbox](specification/postgresql-native-outbox.md).

### Sealed primary-key UPDATE and exact column authority (0.47)

The separate host-only ordinary UPDATE profile permits compiler-sealed non-PK assignments with one exact bound primary key, mandatory exact column UPDATE grants and actual one-row outcomes. Zero/duplicate/serialization errors roll the entire owned transaction back. Real same-transaction read-your-write and competing serializable write tests passed. See [UPDATE scope](specification/postgresql-update.md).

### Native ordered typed UPDATE (0.48)

The explicit `transaction db update plan` mode uses actual native checked computation with typed bound UPDATE under separately approved exact column rights. Real read-your-write, zero-row/unique rollback, native child loss and actual serializable conflict passed. No tenant/outbox UPDATE or general optimistic version yet. See [native update](specification/postgresql-native-update.md).

### Compiler-sealed optimistic version UPDATE (0.49)

Opt-in ordinary host versioned models require exact nominal expected version and primary key, with compiler-generated checked version increment. Persisted live constraint marker prevents unmarked profile bypass; real stale/missing conflict and maximum-version overflow rollback verified. No native CAS or automatic retries yet. See [version CAS](specification/postgresql-version.md).

### Native optimistic version CAS (0.50)

The explicit `transaction db version plan` profile binds native typed expected-version results to sealed CAS increments through a distinct v11 broker and exact live marker/role guard. Actual native conflict rollback, maximum overflow, child loss and serializable competitor verified. See [native version CAS](specification/postgresql-native-version.md).

### Symbolic wide checked integer contracts (0.51)

The compiler now proves a bounded primitive-integer subset using exact affine extrema rather than enumerating all wide inputs. Every checked intermediate is validated, precondition admission is explicit and nonempty, and source-bound algorithm-labeled evidence records exact intervals and output range. Actual 64-bit native differential and legacy finite artifact compatibility verified. See [symbolic scope](specification/affine-contracts.md).

### Verified native database calculations (0.52)

`xeo db verify-plan examples/postgresql_native_verified/billing.xeo` prints the exact source-bound calculation proof evidence offline. Optional libpq execution requires the explicit verified-plan manifest and local approved PostgreSQL configuration. A native precondition rejection rolls the transaction back before confirmed exit 78; no automatic retry. This proves only the sealed calculation's checked typed IR on its admitted domain, not database content, concurrency or machine code. See [verified native calculation plans](specification/postgresql-native-verified.md).

0.53 extends verified native calculations to two exact typed prior operands, with independent admitted domains and a separate v13 protocol. Both entry guards must pass; any rejection rolls back earlier writes. Single-input v12 behavior remains unchanged. See [verified pair plans](specification/postgresql-native-verified-pair.md).

0.54 adds a distinct verified optimistic-version plan whose actual CAS SET consumes a proved calculation output. Native precondition rejection, stale version, constraint failures and serialization failures remain separate confirmed rollback outcomes. See [verified CAS](specification/postgresql-native-verified-version.md); this is not a proof of global database state or row identity.

0.55 adds a stricter verified row profile: the version and verified field ancestry must be observed from the same exact static canonical row key as the CAS target. Repeated CAS on one row is refused. See [strict verified row](specification/postgresql-native-verified-row.md). This is structural provenance plus calculation proof, not a global database invariant proof.

0.56 composes two proved affine native balance updates into an exact mathematical conservation obligation. It rejects individually correct calculations whose deltas fail to cancel, and ties both results to explicit same-table, distinct-row CAS operations. See [verified conservation](specification/postgresql-native-verified-conservation.md). The model proof relies on actual database transaction enforcement and documented assumptions; it is not a universal proof of PostgreSQL or concurrent business correctness.

0.57 adds the explicit runtime-checked conservation profile. Before each native CAS, the broker independently checks the actual decoded old balance, exact observed version and actual dynamic bound values against the certified delta; it checks both final balance readbacks and their mathematical total before committing. See [runtime-checked conservation](specification/postgresql-native-verified-conservation-checked.md).

0.58 introduces a reusable ordinary native transaction plan with compiler-declared external input types and explicit manifest authorization. The trusted broker strictly parses a protected per-invocation input file and binds its values as SQL data only, not query text. See [typed native input](specification/postgresql-native-input.md).

0.59 adds an explicit computed-input ordinary transaction profile. One manifest-approved primitive integer can become an immutable native local and feed checked arithmetic, while all other external values remain host-only parameter data. See [computed input](specification/postgresql-native-input-computed.md).

0.60 combines a strictly validated, explicitly approved external primitive integer input with a mandatory verified native calculation contract applied to an actual SQL parameter. Out-of-domain values trigger the native precondition and roll back earlier transaction writes. See [verified external input](specification/postgresql-native-input-verified.md).

0.61 supports two explicitly approved and independently validated native integer input slots whose combined checked calculation is proved over admitted domains, using a separate preload phase and distinct profile. See [verified input pair](specification/postgresql-native-input-verified-pair.md).

0.62 extends the pure wider integer verifier to a single direct ordered parameter relation, such as balance >= amount, plus ordinary literal interval bounds. It verifies checked intermediate widths over exact integral vertices of the clipped integer domain and keeps the native original precondition gate. See [relational affine proof](specification/relational-affine-contracts.md). The new symbolic relation is not yet enabled in DB verified plans.

0.63 introduces a distinct relational-input verified ordinary database plan. It binds two externally validated native integer values to the exact proved relational calculation and uses the actual native result in a sealed INSERT. See [relational verified input](specification/postgresql-native-input-relational.md).

0.64 debits an actual stored balance using a validated external amount, a proved native subtraction, exact version CAS and an independent runtime check of the actual key, version, SET and final balance readback before commit. See [relational row debit](specification/postgresql-native-input-relational-row.md).

0.65 adds an exact unsigned two-parameter sum-bound proof, such as amount <= UInt64 maximum - balance. It verifies that credit addition cannot overflow within the admitted domain, retaining the native original precondition guard. See [sum relational proof](specification/sum-relational-affine-contracts.md). The new sum relation is initially pure code only.

### Dynamic verified transfer (experimental)

The [0.66 example](examples/postgresql_native_input_relational_transfer/billing.xeo) uses compiler-parsed parameterized declarations and a distinct approved native transaction profile. It proves cancellation of the same positive amount across a debit and credit, checks actual distinct typed row keys, old balances, versions, native SET values and both final balances before committing. External values are supplied in a bounded protected input file; no executable SQL strings or automatic retries. See [scope and limitations](specification/postgresql-input-relational-transfer.md).

### Typed dependent read-only transactions (experimental)

The [0.67 example](examples/postgresql_native_input_read/billing.xeo) reads a rate key using an external typed invoice identifier, calculates the next key in native machine code, retrieves its amount and returns a typed scalar. The explicit manifest approves exact ordered SELECT declarations. One actual repeatable-read READ ONLY transaction retains the same snapshot and the CLI discloses the result only after confirmed commit and child receipt. See [read profile](specification/postgresql-input-read-plan.md).

### Native Optional read results (experimental)

The [0.68 example](examples/postgresql_native_input_optional_read/billing.xeo) explicitly handles an absent optional read with exhaustive native `Some`/`None` matching. Required reads remain required; the manifest must approve each exact cardinality mode. SQL failures, NULL, multiple rows and transport errors do not become absence. See [optional read profile](specification/postgresql-input-optional-read-plan.md).

### Native typed record projections (experimental)

The [0.69 example](examples/postgresql_native_input_record_read/billing.xeo) retrieves two exact named integer columns into an ordinary Xeo struct and applies a native field-based computation. The manifest authorizes record queries separately from scalar reads. Shape, order, logical types and values are validated before the native aggregate is used; only the explicit scalar result is emitted after confirmed commit. See [record read profile](specification/postgresql-input-record-read-plan.md).

### Nullable typed native record projections (experimental)

The [0.70 example](examples/postgresql_native_input_nullable_record_read/billing.xeo) reads a required record whose fee field may be SQL NULL. An ordinary typed `Optional<UInt16>` field is matched explicitly in native machine code. A present zero is not NULL, and a missing required row or database error is not an absent field. See [nullable record read profile](specification/postgresql-input-nullable-record-read-plan.md).

### Fixed native typed arrays (experimental)

The [0.71 example](examples/fixed_arrays.xeo) uses ordinary `[T; N]` array types, exact contextual initialization, native by-value array copy/call/return, and checked dynamic `UInt64` indexing. A constant out-of-bounds index fails compilation; a dynamic index is checked before any addressing. No general heap or GC; see [fixed arrays](specification/fixed-arrays.md).

### Native owned heap (experimental)

The [0.72 example](examples/owned_heap/main.xeo) moves initialized values into a bounded real anonymous read/write memory mapping approved through `[memory.heap]`. `heap.box(value)` produces an affine local owner; `heap.unbox(owner)` consumes it and returns an independent value. Scope, move and supported exception cleanup release storage automatically. No garbage collector or manual free is required. Optional managed graph tracing is now an experimental, separately approved 0.74 profile; deterministically owned resources remain separate. See [owned heap](specification/owned-heap.md).

### Optional garbage collection (experimental)

The [managed graph example](examples/managed_graph/main.xeo) uses explicit `std.gc` and `[memory.gc]` approval. It traces bounded graph nodes, preserving reachable aliases and reclaiming unreachable cycles on explicit or pressure collection. It is not a general `Gc<T>`, background collector, or replacement for deterministic resource ownership. See [managed GC scope and validation](specification/managed-gc.md).

### Native bounded typed JSON POST body (experimental Linux x86-64)

The [0.86 example](examples/http_uint_json_post/serve.xeo) validates one exact declared JSON body and required headers completely before invoking the ordinary checked native numeric handler. See [native typed JSON POST](specification/http-uint-json-post.md). This is not a general JSON parser or production HTTP/TLS/authentication.

### Native bounded HTTP helper graph (experimental Linux x86-64)

The [0.85 example](examples/http_uint_query_graph/serve.xeo) uses an explicitly authorized native numeric endpoint with ordinary statically checked, acyclic scalar helper functions. Distinct graph admission checks enforce bounded reachable calls, checked execution and conservative stack/work limits. See [native HTTP helper graph](specification/http-uint-query-graph.md). General handlers and production web security remain planned.

### Native checked numeric HTTP handler (experimental Linux x86-64)

The [0.84 example](examples/http_uint_query/serve.xeo) validates a bounded canonical UInt64 query and invokes one ordinary checked application-defined UInt64→UInt64 function in native code before serializing a canonical JSON numeric response. See [native numeric handler](specification/http-uint-query.md). General handlers, effects, routing, JSON schema and public web security remain planned.

### Native bounded HTTP text query (experimental Linux x86-64)

The [0.83 example](examples/http_text_query/serve.xeo) serves one explicitly authorized loopback GET endpoint with a strictly decoded bounded query and context-specific escaped text response. See [HTTP text query](specification/http-text-query.md). This is a restricted native endpoint, not general routing, authentication or production web security.

### Native bounded HTML text escaping (experimental Linux x86-64)

The [0.82 example](examples/html_text/main.xeo) validates one explicitly authorized bounded printable-ASCII input before emitting HTML-escaped text through a dedicated native context sink. The compiler prevents unchecked token-to-sink paths and the runtime enforces exact descriptor and buffer bounds. See [HTML text escaping](specification/html-text.md). General sanitization, Unicode and web integration remain planned.

### Sealed native secret equality (experimental Linux x86-64)

The [0.81 example](examples/secret_equality/main.xeo) explicitly authorizes one fixed-width comparison of two opaque 32-byte input tokens. The compiler denies raw secret escapes and reserves the Secret marker against spoofing; the runtime verifies nondumpability before input, uses exact descriptor checks and emits only an explicitly permitted equality bit or generic invalid-input outcome. See [secret equality](specification/secret-equality.md). General Secret<T> and side-channel resistance remain unproven and outside this profile.

### Checked untrusted decimal input (experimental Linux x86-64)

The [0.80 example](examples/checked_stdin/main.xeo) adds a real explicitly granted inherited regular-file fd0 boundary. A sealed single-use Untrusted<DecimalLine> source token requires a named validator returning a real typed Result<UInt64,InputError>, with exact kernel read permissions and bounded native parsing. See [checked stdin](specification/checked-stdin.md); general untrusted data and other I/O remain planned.

### Native executable hardening (experimental Linux x86-64)

The 0.79 compiler checks startup personality across existing console, local listener and database child emitters; strict ELF checks reject executable/writable and overlapping mapped ranges, invalid stack and entry layouts, and inappropriate evidence locations. Actual kernel mappings and startup/denial tests validate the restricted profile, not general ASLR/CFI or production readiness. See [x86 executable hardening](specification/x86-executable-hardening.md).

### Bounded owned scalar vectors (experimental)

The [0.78 example](examples/owned_heap_vector/main.xeo) adds an explicitly typed local affine HeapVec<T> with variable length inside a fixed capacity of 1–61 scalar values, checked read/update/push/pop, deterministic cleanup and no reallocating or exposed pointers. See [bounded heap vectors](specification/owned-heap-vector.md).

### Non-consuming heap access (experimental)

The [0.77 example](examples/owned_heap_access/main.xeo) adds `heap.peek(owner)` to copy a typed payload without consuming the owner, and `heap.replace(owner, newValue)` to replace the complete payload in an available mutable owner without allocating another heap block. Copies remain independent; no heap addresses or references escape. Only supported concrete payloads and a bounded approved heap are admitted. See [owned heap access](specification/owned-heap-access.md).

### Affine owned heap function transfer (experimental)

The [0.76 example](examples/owned_heap_transfer/main.xeo) moves an exact concrete `HeapBox<T>` into or out of an ordinary nonthrowing function. Incoming parameters are owned by the callee and automatically reclaimed if they remain live at return. Returned owners are moved into callers without copying or releasing the owned allocation. Duplicate moves and wrong payload types fail static checking; ignored non-Unit return values must be explicitly bound or consumed. This is a bounded Linux x86-64 console profile, not unrestricted heap references, arbitrary affine types, or exception-safe ownership transfer. See [owned heap transfer](specification/owned-heap-transfer.md).

### Optional typed managed graphs (experimental)

The [0.75 typed graph example](examples/typed_managed_graph/main.xeo) adds explicit `Gc<T>` for primitive integer, Bool and distinct nominal payload types, checked homogeneous edges, and runtime logical type tags. Legacy managed graph output is unchanged. See [typed managed GC](specification/typed-managed-gc.md); general managed types, call-stack tracing and resource finalizers remain out of scope.


### Experimental two-field JSON POST (0.87)

A fixed ordered UInt64 pair can now enter the ordinary checked native leaf handler through the bounded loopback POST profile. See [the exact supported schema, limitations and native acceptance](specification/http-uint-json-pair-post.md). NAT gateway functionality is [planned separately](specification/gateway.md), and ordinary applications receive no packet-forwarding privileges.

### Separate gateway preflight (0.89 experimental)

The offline checked IPv4 NAT planner and actual disposable kernel fixture
remain distinct from ordinary application authority. A separately built,
read-only `xeo-gateway-provision preflight` now checks an explicitly
authorized dedicated namespace, exact reviewed artifacts, static topology
and observed global conntrack ceiling. It neither installs firewall rules nor
enables forwarding. Global ceiling observation is not isolated resource
enforcement; deployment remains unsupported. See [gateway specification and
scoped kernel evidence](specification/gateway.md).

### Independently checked inactive gateway apply (0.90 experimental)

The optional administrator-only `xeo-gateway-provision` has a separate
`verify-rules` observation and explicitly approved `apply-inactive`
operation. It verifies the observed normalized nft rule inventory against
an independent typed policy model, requires a pinned dedicated namespace
and cooperative exclusive lease, and never enables forwarding. It rejects
an excessive global conntrack ceiling and unsupported range readback before
mutation. Full activation, isolated state limits and general deployment
remain unimplemented. See [gateway specification](specification/gateway.md).
