# Roadmap and feature status

## Current status (0.72 experimental bootstrap)

This table records the implemented Rust source subset as described in [bootstrap.md](bootstrap.md) (0.1) and [numeric-nominal.md](numeric-nominal.md) (0.2) and [structs.md](structs.md) (0.3) and [enums-match.md](enums-match.md) (0.4) and [optional-result.md](optional-result.md) (0.5) and [generic-functions.md](generic-functions.md) (0.6) and [generic-aggregates.md](generic-aggregates.md) (0.7) and [stack-borrows.md](stack-borrows.md) (0.8) and [affine-values.md](affine-values.md) (0.9) and [native-arena.md](native-arena.md) (0.10) and [typed-exceptions.md](typed-exceptions.md) (0.11) and [finally.md](finally.md) (0.12) and [exceptional-cleanup.md](exceptional-cleanup.md) (0.13) and [capability-manifest.md](capability-manifest.md) (0.14) and [loopback-listener.md](loopback-listener.md) (0.15) and [http-loopback.md](http-loopback.md) (0.16) and [embedded-html.md](embedded-html.md) (0.17) and [sequential-html.md](sequential-html.md) (0.18) and [embedded-site.md](embedded-site.md) (0.19) and [finite-postconditions.md](finite-postconditions.md) (0.20) and [finite-preconditions.md](finite-preconditions.md) (0.21) and [postgresql-schema.md](postgresql-schema.md) (0.22) and [postgresql-queries.md](postgresql-queries.md) (0.23) and [postgresql-runtime.md](postgresql-runtime.md) (0.24 host-only runtime) and [postgresql-native-assertion.md](postgresql-native-assertion.md) (0.25 brokered native DB assertion) and [postgresql-native-handler.md](postgresql-native-handler.md) (0.26 native Optional handler) and [postgresql-write-pair.md](postgresql-write-pair.md) (0.27 atomic trusted-host write pair) and [postgresql-native-transaction.md](postgresql-native-transaction.md) (0.28 explicit native transaction) and [postgresql-rollback-handler.md](postgresql-rollback-handler.md) (0.29 typed rollback catch) and [postgresql-owned-transaction.md](postgresql-owned-transaction.md) (0.30 host owned rollback-only), versus long-term scope. The compiler increments passed actual native numeric, finite aggregate, enum/match, built-in generic tagged values and integrity-trap tests; independent release acceptance and exact measurements are recorded separately. **Targeted** is not implemented or tested. **Implemented** indicates actual feature logic. **Tested** requires reproducible successful and negative test evidence; **formally verified** requires exact proof report meeting assumptions; **experimental** is usable subset without production assurance. Planned features remain explicit. Unsupported constructs must fail at compiler diagnostics and unsupported security targets must fail before application code.

| Area | Bootstrap scope | Full target status |
|---|---|---|
| Native compilation | Implemented (experimental): Linux x86-64 ELF from independently parsed Xeo; no interpreter | ARM64 / macOS / Windows / WASM planned |
| Lexer/parser/AST/type checker/IR | Implemented: primitive subset, lexical scopes and typed functions | Full grammar/resolution/generics planned |
| Int, Bool, String, Unit | Implemented: static scalar/immutable strings, checked signed/unsigned arithmetic for 8/16/32/64-bit integer widths | Decimal, user-defined generic ADT, collections planned |
| Algebraic enums and exhaustive match | Implemented/tested: finite unit and named-payload variants, explicit qualified constructors, exhaustive match statements and immutable arm-local binding | Match expressions, recursive heap sums, nested/guard patterns and generic ADTs planned |
| Optional and Result | Implemented/tested: closed finite built-in type instances, explicit typed constructors and exhaustive matching | Generic inference, must-use tracking and propagation planned |
| Generic functions | Implemented/tested: explicit 1–4 type arguments, bounded deterministic concrete specialization, ordinary type checks for every generated instance | Universal bounded-template checking, inference and traits planned |
| User generic aggregates | Implemented/tested: explicit bounded finite generic structs/enums with concrete specialization and exact identity | Inference, recursive heap types, constraints/traits and universal checking planned |
| Typed structs | Implemented/tested: finite nonrecursive struct layouts, exact named fields, whole-value copy/return/arg and field reads | Field mutation, methods, heap/borrowed aggregates planned |
| Distinct nominal types and numeric conversion | Implemented/tested: primitive-backed declaration, exact identity, explicit constructor/unwrap, checked integer conversions | UUID, module identity, refinements, generic/aggregate nominal representations planned |
| Control flow/function calls | Implemented: let/var, assignment, return/if/else/while, strict typing and exhaustive enum match statements | Rich patterns, match expressions and closures planned |
| Memory safety | Implemented limited scalar and finite aggregate copy-value subset with call-scoped shared/exclusive stack borrowing; no user-visible unsafe pointers or general OS heap; bounded native arena separately tested | General aggregate/heap ownership and regions planned; no proof claim |
| Stack borrowing | Implemented/tested: whole-local call-scoped shared/exclusive references, exact types, conservative alias checks, value snapshots | Aggregate/heap ownership, stored/escaping references, reborrows and region inference planned |
| Affine Owned values | Implemented/tested: primitive/nominal wrapper, consuming moves, conservative definite availability and reinitialization | General aggregate/heap ownership, borrowing Owned, lifetime inference and destructors planned |
| Native arena | Implemented/tested: unique affine scalar cells, 128 live slot bound, deterministic scope/return release and checked runtime reuse | General heap, reference to arena owners, nested resources, user destructors, concurrency and production allocator planned |
| Exceptions | Implemented/tested: explicit nominal scalar throws, typed catches, static effect checking and native tagged propagation (bounded local arena cleanup; affine signatures/ref parameters excluded); checked arithmetic remains fatal | Exception-safe resource cleanup, async and broader effect propagation planned |
| Native finally | Implemented/tested: single nonescaping finalizer body, pending return/error preservation and nested order | General resource unwinding, escaping cleanup effects and async cancellation planned |
| Exceptional arena cleanup | Implemented/tested: restricted local arena owners released on recoverable transfers and returns through finally | General resource lifetimes, affine signatures, reference interactions and arbitrary-expression exception safety planned |
| I/O and capabilities | Implemented/tested: explicit manifest/import stdout plus one approved literal IPv4 loopback TCP or bounded HTTP listener | General network/destination, FS/env/package attenuation planned |
| OS enforcement | Implemented experimental Linux x86-64 minimal seccomp deny-by-default, trusted loopback startup, exact syscall/argument checks, fail-closed startup | Linux general scoped resource policy and all other platform backends planned |
| Formal verification | Implemented/tested: exhaustive finite typed-IR ensures and total requires with actual entry guard for pure Bool/Int8/UInt8 subset | Static caller proof, broader VC/SMT, independent certificates and compiler proof planned |
| Secret/untrusted/validated types | Not implemented | Information-flow and validated sinks planned |
| Async/concurrency | Not implemented | Structured bounded concurrency planned |
| CLI and reports | Implemented build/check/run and basic hash-bound sidecars; no proof report | Full package, LSP, docs, security/provenance planned |
| PostgreSQL models/queries/ORM | Implemented/tested offline schema, exact nominal read-query plans/static parameterized SQL, real external PostgreSQL artifact tests; optional trusted-host native libpq verified TLS bound read-only transactions and typed decoding; 0.25 first native brokered integer assertion, strict dedicated manifest and private IPC; 0.26 ordinary checked native Optional handler; 0.27 closed INSERT and actual host atomic write pair; 0.28 native explicit two-INSERT transaction; 0.29 typed native rollback handler; 0.30 trusted-host owned rollback-only transaction | General Xeo source query expressions/capabilities, writes, ownership-managed transaction scopes, migrations/pooling/tenant RLS and remaining stages planned |
| Web/static serving | Implemented/tested narrow loopback HTTP, fixed embedded HTML/CSS/JS site and up to16 finite sequential clients | General asset directories, route framework, concurrent server, TLS and frontend support planned |
| Native frontend/SSR | Not implemented | Stages 4–6 planned |
| Benchmarks and binary size | Measure actual bootstrap binary and tests | Comparative workloads pending |
| Production readiness | Not approved | Independent threat/TCB review and validation required |
| Self hosting | Not implemented | Long-term milestone after stable core |

0.31 adds actual native phase-controlled inner catch with an owned rollback-only host handle. See [precise staged transaction semantics](postgresql-staged-transaction.md). General typed transaction capabilities remain planned.

0.32 adds the separate sealed lookup plan and actual serializable mixed owned trusted-host transaction, with checked dynamic bound values and actual SSI rejection. See [mixed transaction semantics](postgresql-mixed-transaction.md). Native source-level mixed transaction dataflow remains planned.

0.33 uses the actual checked native calculation result as a dynamic bound parameter in a real owned serializable scope. See [native mixed dataflow](postgresql-native-mixed.md). General transaction sequencing and arbitrary source values remain planned.

0.34 introduces a generalized ordered trusted-host engine using 2–16 exact sealed lookup and INSERT plans under one actual owned serializable connection, with per-step sticky errors. See [general plan](postgresql-transaction-plan.md). Native generalized plan compilation remains planned.

0.35 compiles generalized bounded native transaction plans, exact approved order, actual prior-result slots and checked dynamic binds on the common owned engine; see [native ordered plan](postgresql-native-ordered-plan.md). Next actual tenant-aware schema/RLS, separate tenant runtime approval, and broader transaction/source/ORM capabilities.

0.36 compiles tenant-aware composite schema and actual role-bound PostgreSQL FORCE RLS; schema-only executable tenant access fails closed. See [tenant schema](postgresql-tenant-schema.md). Next separate trusted tenant runtime authorization and catalog drift verification.

0.37 connects the explicit tenant schema and ordered trusted runtime with separate UUID-derived role approval, actual verified live catalog drift checks and typed tenant binds. See [tenant runtime](postgresql-tenant-runtime.md). Native scoped tenant source, broader ORM, pooling and migrations remain planned.

0.38 compiles dedicated native tenant ordered plans, reserved compiler authority marker and actual trusted broker-injected tenant binding on real catalog-verified role-bound transaction engine. See [native tenant plan](postgresql-native-tenant-plan.md). Next bounded actual safe connection reuse, migration, further type/effect and ORM work.

0.39 provides an actual bounded synchronous local tenant pool with verified reset/reuse and independent observed backend reuse/limits/discard. See [tenant pool](postgresql-tenant-pool.md). Async/fleet-wide pooling, broader ORM and safe migration tooling remain planned.

0.40 adds deterministic offline schema diff and safe additive migration plans. Actual PostgreSQL ordinary and tenant fixture catalogs matched freshly created target schemas; live execution/history/role approval remains planned. See [migration planning](postgresql-migration-plan.md).

0.41 implements explicit reviewed ordinary migration execution and read-only status through an optional separate migration authority with exact catalog/history guard and real transactional DDL plus bound history row. Tenant live apply, migration adoption and production still planned. See [runtime](postgresql-migration-runtime.md).

0.42 checks actual ordinary application role privileges, denies database/schema/object ownership and extra mutation authority, and refuses tenant-role or actual RLS catalog usage in ordinary profiles. Dedicated tenant and migration role modes remain separate. See [application guard](postgresql-application-role.md).

0.43 extends explicit reviewed migration/status to same-scope tenant additive plans, separate non-tenant owner and exact actual FORCE RLS/policies/composite constraint/index/trigger before and after. Both tenants retained isolated data under new runtime approvals; old approvals refuse changed schema. See [tenant migration](postgresql-tenant-migration.md).

0.44 adds a separate compiler-sealed ordinary outbox enqueue operation under explicit owned business transaction approval. Actual duplicate IDs/keys roll back the whole scope, exact live business and event shape is verified before work, and real precommit invisibility confirmed. Dispatcher/tenant/native outbox support remain planned. See [outbox](postgresql-outbox.md).

0.45 adds an opt-in generated outbox delivery ledger, distinct restricted dispatcher role, committed claim and exact token-consuming acknowledgment with expiry, stale detection and retained capped attempts. Actual concurrency/expiry/lock wait and role drift tested; no external effects or exactly-once promise. See [delivery ledger](postgresql-outbox-delivery.md).

0.46 compiles dedicated native ordinary outbox plans through distinct v9 broker authority, native integer business dataflow and one final typed literal enqueue. Actual duplicate and native child loss after both statements before commit rolled back. Opted-in v8 is producer-only. See [native outbox](postgresql-native-outbox.md).

0.47 adds closed ordinary primary-key UPDATE declarations and separately authorized owned host scopes requiring exact approved UPDATE column grants. Actual read-your-write, prior insertion rollback on missing key, unique collision rollback and serializable conflict verified; native/tenant/outbox UPDATE and optimistic version remain planned. See [UPDATE](postgresql-update.md).

0.48 compiles distinct native ordered UPDATE profiles through v10 typed broker, actual native lookup/checked integer computation into UPDATE/lookup and real one-row/rollback/serialization failures. Prior v7/v8/v9 artifact encodings remain unchanged. See [native UPDATE](postgresql-native-update.md).

0.49 adds explicit versioned ordinary update metadata with exact PK+expected version compare, compiler-generated checked increment, live persisted marker and typed stale-or-missing rollback. Real CAS, maximum-value overflow, unmarked denial and serializable conflict tested; native CAS remains planned. See [version](postgresql-version.md).

0.50 native distinct version profile uses exact typed nominal expected-version slot and sealed CAS update through v11 broker; real stale/missing status95, maximum CHECK, child loss and serializable conflict passed. Prior profile artifact bytes retained. See [native CAS](postgresql-native-version.md).

0.51 expands mandatory verification to symbolic exact affine ranges for narrow pure wide primitive-integer functions, exact nonempty admitted intervals and checked intermediates with source-bound v3 evidence, real 64-bit native boundary tests, and byte-identical legacy finite-only artifacts. No SMT or live DB/native backend formal proof. See [affine verification](affine-contracts.md).

## Major phases

1. **Language foundations** — stabilize grammar and semantics, threat model/TCB, type/ownership/capability/exception/verification designs, Rust workspace, native backend, actual hello binary, positive/negative tests, reproducibility and actual size. Prefer a compact independent bootstrap over unnecessary complexity, then evaluate Cranelift/LLVM/LLD.
2. **Core language** — variables/functions/control flow, structs/enums/generics, inference, nominal/refinement types, checked arithmetic, optional/Result, exhaustive match.
3. **Memory** — ownership, exclusive/shared borrows, region inference, deterministic cleanup, safe allocation/collections and negative lifetime/alias/thread tests.
4. **Exceptions/effects** — typed throws, try/catch/finally, propagation/inference, cleanup, cancellation and exact diagnostics.
5. **Security** — capability algebra/manifest, runtime+OS fail closed, port/network/FS/dependency restrictions, secrets/untrusted flow, bypass tests.
6. **Formal verification** — contracts and VC generation, solver/proof checker, refinements/arithmetic/loops, reports and unresolved obligations.
7. **Standard library/concurrency** — modular core/string/collections/math/decimal/UUID/time, JSON/TOML/CSV, compression/encoding, audited crypto/RNG, HTTP/TLS/TCP/UDP/FS/env/process, logs/metrics/tests, async/channels, DB. Establish early web and PostgreSQL stages in parallel only where foundations are stable.
8. **Toolchain** — package resolver, tidy/format, LSP, tests/bench/docs/audit, locked integrity, reproducible artifacts and secure publishing.
9. **Optimization** — selective links, LTO, specialization, escape, DCE, startup/size/memory, incremental/cross-compile and reproducible benchmarks. Security retained.
10. **Self-hosting** — implement compiler in Xeo, bootstrap reproducibly, validate independently and explore diverse double compilation.
11. **Production readiness** — independent audits, memory/effect/verification soundness, differential/fuzz and runtime penetration tests, platform enforcement, stable spec and compatibility guarantees.

## Native web milestones (after required minimum enforcement)

1. Secure HTTP/1.1 static serving, bounded requests/connections, embedded hashed manifest, MIME/conditional/range compression and actual negative tests.
2. Typed routes/JSON/errors/authn+authz, async and TLS; compiler route analysis and typed API clients.
3. HTTP/2, WebSockets/SSE/streaming, platform I/O/load testing, HTTP/3+QUIC.
4. Declarative native components, SSR, static generation/escaping, stream and progressive enhancements.
5. WASM target and audited interop, reactive components, typed client/hydration/routing and no server secrets.
6. Full-stack optimization and independent security evaluation.

## PostgreSQL milestones

1. Audited secure driver, TLS, typed bind/decode, scoped capability, simple bounded pool and actual PostgreSQL tests.
2. Native models/schema/query validation/relationships/introspection.
3. Migration plans/checksum/drift/locking/destructive approval and separate identity.
4. Advanced async bounded pools/cleanup/cancellation/rotation/serverless.
5. Tenant-aware models and actual RLS/role/foreign key/connection isolation, separate admin scope.
6. Database invariants and formal contracts including isolation/concurrency/retry assumptions.
7. Binary/pipelining/prepared/streaming/COPY/replica consistency-aware optimization and measurements.
8. Independent audits/compatibility/load/fault and migration safety, documented precise guarantees.

## Release discipline

Every increment supplies runnable examples, automated positive/negative tests, documented supported features, reproducible build instructions and incremental commit history; if tests unavailable, say exactly what was not verified. Do not introduce fake checks, silently accept syntax, hide target limitations, report unverifiable properties as proven, or disable security for speed. Benchmarks and technical tests do not substitute for independent production security review. Full scope is multi-stage engineering, not a claim of completed language based on a prototype.

The 0.14 stdout-only manifest grants an explicit ceiling; source import is also required, and native policy is exit-only or fd1 write/exit. Broader networking, filesystem, package/dependency capabilities remain planned.

0.52 connects the checked calculation proof to a dedicated native ordered PostgreSQL plan with exact source-and-proof digests, mandatory callee precondition gates, and rollback before confirmed precondition error. The database engine and concurrent invariants are outside that mathematical proof. See [verified native plans](postgresql-native-verified.md).

0.53 extends explicit verified plans to two independent typed input slots with exact affine admitted domains; preserves single-input v12 behavior and separates pair wire/argument encoding. See [verified pairs](postgresql-native-verified-pair.md).

0.54 composes checked calculation proof and native optimistic CAS with direct verified output-to-SET dataflow, distinct protocol and exact ordinary scoped role and live marker. No proof of lookup/CAS row identity or global DB invariants. See [verified CAS](postgresql-native-verified-version.md).

0.55 adds strict same-row provenance through static exact canonical PK observations and actual verified calculation-to-CAS lineage; every calculation output contributes via the checked return ancestry to an actual CAS SET. See [strict verified row](postgresql-native-verified-row.md). No mathematical dependence or global DB proof claim.

0.56 proves conservation of two modeled balances on exact independent admitted domains by composing the checked affine return forms, and binds each result to its actual distinct-row CAS. Existing actual serializable transaction enforcement is a separate boundary. See [verified conservation](postgresql-native-verified-conservation.md).

0.57 independently cross-checks the actual native CAS bindings and actual final balance readbacks against the proved mathematical transfer before commit. See [runtime-checked conservation](postgresql-native-verified-conservation-checked.md).

0.58 adds reusable ordinary native database plans with exact source/manifest typed runtime input declarations, protected input snapshots and trusted host-only parameter data. See [typed input](postgresql-native-input.md).

0.59 extends the explicit ordinary input profile to one manifest-approved primitive integer imported into an immutable native slot, whose checked arithmetic result reaches an actual approved INSERT. See [computed input](postgresql-native-input-computed.md).

0.60 connects the admitted-domain proof and actual native precondition gate to an explicitly approved external integer parameter. See [verified external input](postgresql-native-input-verified.md).

0.61 adds two distinct exact approved external primitive integer imports over dedicated private initial protocol phases; the same checked binary function is proved and lowered to native execution. See [verified input pair](postgresql-native-input-verified-pair.md).

0.62 extends exact symbolic affine verification over a single direct ordered parameter relation and literal box bounds, with integral clipped-domain vertices, checked intermediate arithmetic and distinct v4 source-bound evidence. See [relational affine contracts](relational-affine-contracts.md); the new symbolic relational proof remains outside DB profile scope.

0.63 integrates the new exact integer-order proof exclusively with a distinct typed paired-input ordinary transaction profile, binding the actual native result to a sealed INSERT. See [relational verified input](postgresql-native-input-relational.md).

0.64 connects the relational proof to an actual dynamically selected version-marked row with structural same-input key provenance and independent actual bind/readback enforcement. See [dynamic relational debit](postgresql-native-input-relational-row.md).

0.65 proves supported affine arithmetic over an exact upper-sum clipped unsigned integer domain (total native type-max-minus-parameter guard), with distinct v5 source-bound evidence. See [sum relational contracts](sum-relational-affine-contracts.md). Existing DB profiles still exclude the new sum symbolic relation.

0.66 composes exact debit and upper-sum credit proofs for a bounded, approved dynamic two-row transaction and independently checks actual bindings, ordered updates, final readbacks and mathematical total. See [transfer profile](postgresql-input-relational-transfer.md). General transaction capabilities remain planned.

0.67 adds approved, statically typed ordered required scalar queries with native dependent computations, an owned actual READ ONLY REPEATABLE READ transaction and final CLI result gated by confirmed commit. See [read profile](postgresql-input-read-plan.md). Optional and record projections, general transactions and application/user authorization remain planned.

0.68 extends bounded native read-only plans with explicit required/optional cardinality, actual zero-row Optional decoding and native exhaustive typed handling. See [optional read profile](postgresql-input-optional-read-plan.md). Record/multi-column and nullable field projections, general queries, and row authorization remain planned.

0.69 adds required multi-column read projections to an ordinary closed typed struct and actual native field-based calculation. See [record read profile](postgresql-input-record-read-plan.md). Nullable columns, rowsets, broader schema and user authorization remain planned.

0.70 adds explicit native Optional fields within required typed records, actual SQL NULL decoding distinct from row absence, and validated exhaustive native handling. See [nullable record read profile](postgresql-input-nullable-record-read-plan.md). Ordered rowsets, general collections, optional whole-record results and broad authorization remain planned.

0.71 adds ordinary fixed-length typed value arrays with bounded stack layout and native checked index evaluation, a foundation for future ordered data collections. See [fixed arrays](fixed-arrays.md). General heap/lifetime inference, dynamic collections, element mutation, rowsets, and formal array contracts remain planned.

0.72 adds an explicitly authorized bounded real native heap mapping with move-only local owners and deterministic cleanup. See [owned heap](owned-heap.md). 0.73 adds bounded nonescaping local shared/exclusive loans (general lifetime inference and owned-heap references remain planned). 0.74 adds optional managed graph tracing as a distinct native profile. 0.75 adds bounded homogeneous typed `Gc<T>` scalar and nominal payloads; arbitrary managed graphs and general function roots remain planned; no mandatory garbage collection or critical resource finalizers. 0.76 allows concrete affine heap boxes to move through ordinary nonthrowing function parameters and returned values, with deterministic cleanup of unconsumed owners and distinct transfer-profile evidence; no generic owner signatures or heap borrows. 0.77 adds independently copied whole-payload heap reads and same-type in-place replacement through an available mutable owner, without extra mapped memory or new privileges. 0.78 adds bounded local affine scalar vectors with variable length inside fixed explicitly approved capacity, checked index/push/set/pop, and deterministic block cleanup. See [owned heap vectors](owned-heap-vector.md). No general unbounded List, owner elements or vector references.

The [security charter](security-charter.md) defines normative cross-cutting security requirements, exact evidence and test/proof distinction. Prioritize native executable hardening (XE-BIN-01/CAP-01) and the first real explicitly approved typed untrusted-input boundary (XE-IN-01/02) before convenience APIs or broad process/network privileges. Targets and proposed policy profiles remain planned until independently verified.

0.79 implements the restricted x86 [effective native executable hardening](x86-executable-hardening.md) milestone under XE-BIN-01/CAP-01. Next actual bounded typed external-input validation under XE-IN-01/02, without expanding ambient authority.

0.80 adds the first actual [checked inherited input boundary](checked-stdin.md), explicit manifest format, sealed source-only raw token, native canonical decimal validation and ordinary typed Result, bounded one-byte reads and no general IO authority. General untrusted types, context validators and secret handling remain planned.

0.81 adds the first isolated [sealed secret equality profile](secret-equality.md), with explicit manifest authorization, two source-only opaque tokens, globally reserved Secret identifier, a verified nondumpable native startup gate, exact descriptor and kernel bounds, fixed-work comparison for valid fixed-width inputs and explicit typed disclosure. It does not implement general secret values, cryptographic authentication, or an information-flow theorem.

0.82 adds a native [bounded HTML text-context sink](html-text.md) with explicit input and output authorization, whole-input validation and exact encoding before output. No general HTML sanitizer, unconstrained string or web integration is claimed.

0.83 connects bounded contextual HTML text output to a [native loopback HTTP query](http-text-query.md): exact single path and field, explicit listener/format authority, one-pass printable-ASCII percent decoding, fixed template and exact Content-Length. General request handlers, routing and public web security remain planned.

0.84 adds one actual [native checked UInt64 HTTP handler](http-uint-query.md): an exact loopback path and field, canonical bounded UInt64 query, ordinary application-defined checked scalar function with closed IR and frame, and native JSON scalar result serialization. Broader routes, handler effects, schemas, security policies and TLS remain distinct planned work.

0.85 adds [bounded pure checked native HTTP helper graphs](http-uint-query-graph.md), preserving the distinct leaf profile, with exact candidate call closure and conservative static stack/work bounds. All graph functions execute actual ordinary checked machine code; no broad effects or recursion are supported.

0.86 adds the [native bounded typed JSON POST body](http-uint-json-post.md) profile: exact local endpoint and required headers, complete declared-body receive/validation with one preserved read budget, canonical UInt64 field and native checked leaf handler result. General JSON schemas, web routing, auth and TLS remain planned.
