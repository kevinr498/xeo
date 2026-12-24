# Xeo Roadmap

Xeo aims to combine approachable syntax, native execution, rigorous static typing, capability-based security and verifiable correctness. This is a roadmap, not a promise of production support. Every completed item requires tests and evidence.

| Milestone | Status | Release gate |
|---|---|---|
| 0.1: Native console bootstrap | **Complete (experimental)** | Independent Rust compiler, native static Linux x86-64 ELF, typed basic language, tested deny-by-default console sandbox |
| 0.2: Numeric and nominal types | **Complete (experimental)** | Checked widths and conversions, distinct identity and rejection tests, differential arithmetic |
| 0.3: Typed value structs | **Complete (experimental)** | Finite named fields, typed nested reads, native value copies and aggregate returns |
| 0.4: Tagged enums and exhaustive match | **Complete (experimental)** | Unit / typed payload variants, exhaustive one-time dispatch, layout validation and native copy ABI |
| 0.5: Typed Optional and Result | **Complete (experimental)** | Closed generic instances, explicit constructors, exhaustive matching and native value ABI |
| 0.6: Explicit generic functions | **Complete (experimental)** | Deterministic closed specialization, concrete static checks, native ABI, bounded expansion and rejection tests |
| 0.7: Explicit generic structs and enums | **Complete (experimental)** | Concrete instantiation, strict nominal identities, finite layout and recursive-cycle rejection, exhaustive matching |
| 0.8: Call-scoped stack borrowing | **Complete (experimental)** | Typed shared/exclusive whole-local loans, overlap rejection, copy snapshots, native safe deref/mutation |
| 0.9: Affine scalar ownership | **Complete (experimental)** | Explicit Owned<T>, consuming moves, definite availability through branching and loops, exact transfer/reinitialization |
| 0.10: Bounded native scalar arena | **Complete (experimental)** | Unique move-only allocation, deterministic scope/return release, native occupancy/reuse/exhaustion |
| Core types and ownership | Planned | Aggregate and general heap ownership, lifetime regions, extensible cleanup; generic bounds and inference |
| 0.11: Native typed recoverable exceptions | **Complete (experimental)** | Explicit nominal throws, static effect checks, native tagged propagation, typed catch; unsafe resource combinations rejected |
| 0.12: Native finally | **Complete (experimental)** | Single native finalizer, exact pending return/error preservation, nested cleanup order; copy-only restriction remains |
| 0.13: Exceptional arena cleanup | **Complete (experimental)** | Actual native local arena release on recoverable and through-finally paths; pending error/result preserved, restricted ownership/effect interaction |
| Broader typed exceptions and effects | Planned | General exception-safe ownership, broader effects and async exceptions |
| 0.14: Strict console capability manifest | **Complete (experimental)** | Immediate-parent deny-by-default manifest, explicit stdout grant and source import, native seccomp, immutable policy fingerprint |
| 0.15: Exact one-shot loopback TCP listener | **Complete (experimental)** | Manifest one approved port, literal source entry, trusted loopback provisioning, descriptor isolation, exact kernel filter and real TCP denial tests |
| Broader capability security | Planned | General inbound/outbound destinations, multiple ports, filesystem scopes, package attenuation; fail-closed OS enforcement |
| 0.20: Exhaustive finite typed-IR postconditions | **Complete (experimental)** | Complete Bool/Int8/UInt8 domain enumeration, exact checked semantics, deterministic counterexamples and source-bound proof evidence |
| 0.21: Total finite preconditions & native entry guard | **Complete (experimental)** | Complete requires domain, nonempty admitted set, conditional proof, native fatal guard for all calls and exact evidence |
| Broader formal verification | Planned | Static caller obligations, general verification conditions, SMT, refinement types and contracts; no silently unresolved proofs |
| 0.16: Bounded loopback HTTP root response | **Complete (experimental)** | Strict GET / HTTP/1.1 request subset, exact headers/framing, bounded partial I/O, manifest policy and native kernel tests |
| 0.17: Single compile-time embedded HTML asset | **Complete (experimental)** | Explicit sibling path, immutable snapshot, SHA-256 and read-only evidence, real bounded 16KiB native HTML response, no runtime filesystem |
| 0.18: Bounded sequential embedded HTML connections | **Complete (experimental)** | Literal count1–16, exact fd4 closure/reset, failure isolation and actual native multiple-client tests |
| 0.19: Three-asset static website | **Complete (experimental)** | Explicit HTML/CSS/JS snapshots, exact native route table, MIME/length, read-only asset manifest, finite connections |
| Native web | Planned | General asset directories, routes, cache/compression, concurrent/long-running serving, typed APIs, TLS, SSR and browser target |
| 0.22: Offline typed PostgreSQL model/schema | **Complete (experimental)** | Exact scalar/nominal/nullable model, explicit constraints/FKs, deterministic DDL and metadata/hash artifacts, actual PostgreSQL17 constraint tests |
| 0.23: Offline compiler-typed PostgreSQL reads | **Complete (experimental)** | Exact nominal parameter and projection validation, static parameterized SELECT and OID/nullable/cardinality metadata, actual external PG binding tests |
| 0.24: Trusted-host PostgreSQL read runtime | **Complete (experimental)** | Optional Rust libpq verified TLS/SCRAM loopback reads, typed bound values/decoding, fresh READ ONLY transaction, confirmed commit/rollback, real TLS and negative tests; not callable from Xeo source |
| 0.25: Brokered native integer DB assertion | **Complete (experimental)** | Closed compiler-checked literal query invocation, scoped manifest and verified TLS transaction via trusted host; static sandboxed native child verifies typed integer result through one private fixed-frame exchange |
| 0.26: Native typed Optional result handler | **Complete (experimental)** | Ordinary checked AST/IR/native codegen processes actual Some/None from one committed read-only query; restricted IR, exact nominal type, arithmetic and branching, no host evaluator |
| 0.27: Compiler-typed INSERT and atomic host write pair | **Complete (experimental)** | Immutable distinct approved plans and exact binds; fresh real READ WRITE transaction, atomic commit/confirmed rollback, typed uncertainty, real TLS database fault tests |
| 0.28: Native explicit two-INSERT transaction | **Complete (experimental)** | Closed typed transaction scope, dedicated writer manifest, static pipe-only child, real atomic commit/rollback/uncertainty and authoritative outcome despite native receipt loss |
| 0.29: Typed native rollback-before-catch | **Complete (experimental)** | Pure ordinary compiler-checked native handler receives exact typed stage/reason only after confirmed rollback; handled rollback nonzero, unknown/commit bypass, native failure never changes DB outcome |
| 0.30: Owned rollback-only trusted-host write transaction | **Complete (experimental)** | Move-only consuming commit/rollback, irreversible poison on any operation failure, confirmed rollback/discard before caught error, no later DB work/commit, actual isolated PostgreSQL observation and failures |
| 0.31: Staged native inner rollback catch | **Complete (experimental)** | Exact ordered native phases, actual owned rollback-only host handle, caught second error cannot commit, healthy final request required, distinct IPC and DB outcomes |
| 0.32: Owned serializable lookup/INSERT | **Complete (experimental)** | Distinct compiler-sealed typed lookup, exact mixed approval, actual PostgreSQL SERIALIZABLE READ WRITE, checked dynamic value binding, observed SSI rejection and rollback-only behavior |
| 0.33: Native typed read-to-write calculation | **Complete (experimental)** | Real compiled nominal arithmetic from actual lookup, checked dynamic INSERT value in same owned transaction, rollback on trap, actual SSI and lost-receipt tests |
| 0.34: General bounded ordered owned transaction plan | **Complete (experimental)** | Real 2–16 exact sealed operations and repeated lookup, read-your-own-write, per-step sticky failures and exact all-steps commit |
| 0.35: Generalized native typed ordered transaction plan | **Complete (experimental)** | 2–16 exact approved DB operations, immutable prior typed slots, multiple native computations, dynamic argument positions and lookup keys, late trap rolls all writes back |
| 0.36: Tenant-aware schema and actual PostgreSQL RLS | **Complete (experimental schema-only)** | Composite tenant keys/uniqueness/FKs, enforced FORCE RLS and exact role-bound restrictive policy, actual isolated tenant tests, generic runtime denial |
| 0.37: Explicit tenant-approved runtime and actual catalog drift gate | **Complete (experimental)** | Role-derived authority, tenant binds, verified live schema/RLS, exact internal foreign-key trigger enforcement, actual denied drift and recovered transaction |
| 0.38: Native tenant-authorized ordered plan | **Complete (experimental)** | Reserved authority marker exact position, trusted host injection and derived actual role, live catalog guard, real same source under separate roles, late rollback and tenant drift tests |
| 0.39: Bounded actual reusable tenant connection pool | **Complete (experimental synchronous local)** | Fixed tenant/approval, bounded FIFO deadlines, real PID reuse after DISCARD ALL and fresh catalog gate, active/idle loss discard, shutdown and expiry |
| 0.40: Offline deterministic migration planning | **Complete (experimental bounded)** | Exact sealed old/new schema diff, approved additive nullable column plans, artifact hashing and actual ordinary/tenant catalog comparison; no live apply |
| 0.41: Explicit reviewed migration execution and status | **Complete (experimental ordinary only)** | Separate restricted owner, TLS, actual catalog/history/lock gate, committed DDL + history and verified read-only status/replay |
| 0.42: Ordinary application role authority guard | **Complete (experimental)** | Actual PG17 role/owner/unused privilege denial across five entrypoints, ordinary tenant profile bypass refused, real adversarial native/direct-host checks |
| 0.43: Explicit reviewed tenant migration/status | **Complete (experimental bounded)** | Separate non-tenant migration owner and actual FORCE RLS/catalog preservation, history, distinct A/B postmigration data and access tests |
| 0.44: Compiler-sealed transactional outbox | **Complete (experimental ordinary host enqueue)** | Exact event/key identities, sealed final enqueue with business writes, actual table catalog and lock gate, duplicate rollback and independent visibility tests; no dispatch |
| 0.45: Separate opt-in outbox delivery ledger/claim/ack | **Complete (experimental host-only)** | Actual committed event lease concurrency, expiry/token rejection, attempt cap, distinct column grants, no external sends |
| 0.46: Explicit native v9 transactional outbox producer | **Complete (experimental bounded)** | Native actual business read-your-write and calculation, typed final enqueue, distinct manifest, duplicate and actual child-loss rollback, v8 producer-only |
| 0.47: Sealed typed PK UPDATE and exact column grants | **Complete (experimental ordinary trusted host)** | Actual one-row UPDATE, owned rollback-only, exact role/table shape and real serializable conflict; no native/tenant/outbox UPDATE |
| Native Xeo PostgreSQL | Next / planned | General typed reads/writes, query expressions and calls, application capabilities, mandatory owned transaction scopes and broader DML, migrations, bounded pooling, actual RLS and transactional outbox tests |
| Tooling and optimization | Planned | CLI, package integrity, formatter/LSP, architecture targets, honest benchmarks and reproducible builds |
| Self-hosting and readiness | Research | Bootstrap, independent security review, versioned semantics and compatibility |

See [the detailed feature matrix and engineering roadmap](specification/roadmap.md), [security model](specification/security.md), [web architecture](specification/web.md), [database architecture](specification/database.md), and [all requirements](requirements/acceptance-map.md). High-stakes guarantees require independent review; new capabilities are never enabled until enforcement and negative tests pass.

[Mandatory database integrity requirements](specification/database-integrity.md) expand the PostgreSQL release gates. No raw executable SQL strings in normal code. All query execution, including reads, scoped to checked transaction ownership and database capabilities.
