# User requirements traceability

Source: Xeo project requirements, sections 1–60 (December 2026). This map is a concise checklist, not a replacement for the original brief. The detailed specifications define the long-term semantics; the implementation-status matrix records actual evidence. No item is marked complete solely because its specification exists. The [security charter](../specification/security-charter.md) adds stable cross-cutting XE-* requirement IDs and concrete positive, compile-failure and native adversarial gates to sections 2, 4–17, 19–23, 27–28 and 29–60. New security-sensitive milestones map their exact source, target, proof mode and independently tested scope to these IDs; a roadmap entry alone is not evidence.

| Section | Required area | Acceptance predicate before production claim |
|---:|---|---|
|1|Identity|Independent named language and compiler + CLI, manifest/lockfile, license, reproducible source.|
|2|Non-negotiables|Negative tests, sound static rules, runtime enforcement where needed, no unchecked escapes.|
|3|Syntax|Defined grammar and robust diagnostics for supported constructs.|
|4|Type system|Nominal, refinement and ADT types; all values statically typed; checked conversions/arithmetic.|
|5|Memory|Specified ownership/borrowing/regions and cleanup; negative lifetime/concurrency tests.|
|6|Typed exceptions|Effect signatures, exhaustive handling/propagation, finally and cancellation cleanup.|
|7|Zero-trust|Protected resources denied with OS enforcement and no normal allow-all.|
|8|Ports|Exact inbound/outbound protocol/address/port policy, dynamic validation, DNS/address bypass tests.|
|9|Capability types|Unforgeable effects, attenuation, no ambient access or dependency escalation.|
|10|OS enforcement|Target-specific runtime enforcement, fail closed, documented trusted base.|
|11|Formal verification|VCs, actual solver/checker, sound arithmetic semantics; unknown/timeout never pass.|
|12|Sensitive types|Secret/untrusted flow tracking, no unapproved disclosure, validated context-specific sinks.|
|13|Concurrency|Structured tasks with cancellation, bounded resources and checked ownership.|
|14|Native executables|Actual ELF/native target, measured binary size, no interpreter; optional static link, safe optimizations.|
|15|Hygiene|Safe tidy/check/dry-run, locked/frozen builds, unused code excluded; no accidental edits.|
|16|Packages|Deterministic signed dependencies, provenance, audit, scoped capabilities; no untrusted install scripts.|
|17|Stdlib|Modular audited implementations, protected operations through capabilities.|
|18|Cloud/targets|Proven architecture/OS guarantees; Lambda and fleet limits; target-specific diagnostics.|
|19|Compiler|Lexing, parsing, resolver, typed IR, verification, native codegen and linking.|
|20|CLI|Real, tested commands with human/machine diagnostics, reproducibility, cache and tools.|
|21|Artifacts|Executable-bound security, verification, SBOM, provenance; truthful performed checks.|
|22|Diagnostics|Stable IDs and source ranges with actionable explanation.|
|23|Testing|Native positive and negative tests, fuzzing, security, concurrency, fault and proof tests.|
|24|Repository|Maintainable Rust workspace, specifications, test, example and benchmark organization.|
|25|Phased roadmap|Ordered evidence gates and eventual self-hosting; no feature claims ahead of proof.|
|26|Performance|Reproducible comparison at equal guarantees; no unverifiable speed claims.|
|27|Development rules|No fake/partial-as-complete assertions; feature matrix, incremental commits.|
|28|Initial milestone|Compile and execute real Hello World from Xeo source with native binary; tests and size.|
|29|HTTP server|Native standard library, protocol/TLS and platform scaling, bounded resources; real tests.|
|30|Asset embedding|Compile-time hash/ETag/gzip/Brotli manifest, content lookup, correct cache and capability behavior.|
|31|Single binary|Native complete frontend/backend assets without external runtime; explicit external services.|
|32|Frontend|Wasm target, typed components and safe browser interop; no false JS-free promise.|
|33|Typed APIs|Generated validation/client/schema/docs, explicit errors, no frontend secrets.|
|34|SSR|Escaped typed native HTML, streaming, static optimization and selective hydration.|
|35|Web security|Safe defaults and limits, auth/CSRF/CORS, smuggling/path traversal protections.|
|36|Route analysis|Duplicate/ambiguous routes rejected, explicit public/protected policies, typed params/results/effects.|
|37|Web benchmark|Equivalent protocol/security configurations, latency, memory and throughput.|
|38|Web tooling|Templates, dev/watch/build/inspect, bundle/security reports, integrated API generation.|
|39|Web roadmap|Early static server only after security baseline; progress to native full-stack.|
|40|Native database|Compiler-integrated ORM, initial Postgres, no extra schema language/codegen or dynamic records.|
|41|Models|Typed fields, constraints, references, views, indexes, extensions and concurrency fields.|
|42|Schema generation|Deterministic DDL from actual types; explicit mapping; no inferred destruction.|
|43|Migrations|Checksums, locks/drift/plans/risk, separate identity; approval for destructive ops.|
|44|Typed queries|Static schema/type/relationship/projection/cardinality checking, selective retrieval.|
|45|Typed SQL|Offline snapshot validation, bound parameters, validated dynamic identifiers, no arbitrary raw SQL.|
|46|Relationships|Explicit loading/cascade, detect N+1, tenant/field isolation.|
|47|Database capabilities|Precise read/write/DDL/identity/table/column scope backed by real roles/grants/RLS.|
|48|Connections|TLS chain and hostname, SCRAM/channel binding, rotating secret providers, no production downgrades.|
|49|Pooling|Bounded async leases, queue deadlines, cleanup, cancellation, reconnection and reuse validation.|
|50|Tenant reuse|Trusted transactional context, RLS, clean/discard state, arbitrary GUC changes not an auth boundary.|
|51|Serverless|Lazy zero-min warm reuse, deadlines, per-instance plus fleet diagnosis, optional external broker.|
|52|Transactions|Owned connection, isolated scopes/savepoints, retry safety/outbox, ambiguous commit typed failure.|
|53|DB verification|Explicit concurrency/isolation/external-writer assumptions; constraints—not purely in-memory proof.|
|54|Multi-tenancy|Generated tenant-aware keys/indexes/RLS and authorization, narrow audited cross-tenant admin.|
|55|DB optimization|Binary protocol, prepared/cache/stream/COPY/batch operations, explicit replica consistency.|
|56|DB observability|Redacted metrics/audit/explain, authorize execution of EXPLAIN ANALYZE.|
|57|Deployment|Version compatibility fingerprint/range, fail safe, executable-bound schema artifacts, no auto-DDL.|
|58|DB tests|Real Postgres semantics, tenant cross-join/reuse, TLS and failure/cancellation/idempotency/concurrency.|
|59|DB benchmarks|Comparable drivers/settings/security; latency, throughput, memory, cold/warm, size.|
|60|DB roadmap|Foundation through production audit; established protocols/crypto, staged evidence.|

The production goals are extensive. Prototype stages provide useful compiler evidence but must explicitly refuse unsupported features. Neither port declarations nor database manifests imply deployed firewall modifications, credentials or production service access.

0.15 evidence contributes narrowly to sections 7, 8, 10 and 23: one exact explicitly approved nonzero IPv4 loopback port, source activation required, trusted startup descriptor isolation and actual kernel syscall/argument restrictions. Other capabilities and HTTP requirements (29–39) remain incomplete. See [loopback listener](../specification/loopback-listener.md).

0.16 demonstrates narrow actual HTTP request/response and mandatory port scope contributing to sections 29, 35 and 39 only. Static asset embedding, general API and production security requirements remain incomplete. See [HTTP subset](../specification/http-loopback.md).

0.17 provides partial evidence for sections 29–31, 35 and 39: one compile-time sibling HTML snapshot served from a static executable, no runtime filesystem permission; no multi-asset full frontend, route tree, compression/cache/TLS or production assurance. See [embedded HTML](../specification/embedded-html.md).

0.18 adds partial evidence to sections 29, 35 and 39: actual finite sequential HTTP connections with exact approved port, per-connection state cleanup, resource bounds and kernel close restriction. General server/routing/authentication/TLS/full frontend requirements remain incomplete.

0.19 contributes partial evidence for sections 29–31, 35 and 38–39: explicit three-asset native static site with exact MIME and routes, immutable compile-time content manifest and no runtime file access. Full static asset directories/optimizations, API/auth, public HTTPS and general frontend/tooling remain planned.

0.20 gives partial actual evidence for sections 11, 20–23, 25 and 28: restricted explicitly declared postconditions proven under finite checked typed-IR semantics, deterministic complete enumeration, counterexample/budget failure and read-only source-bound proof evidence. General contracts, SMT, compiler proofs and database invariants (53) remain planned.

0.21 partial evidence for section 11 and 20–23/25/28: total finite requires, admitted/excluded conditional proof and actual mandatory native function guard. Not proof of database invariants. [Database integrity](../specification/database-integrity.md) adds explicit gates for 40–60: no ordinary raw executable SQL strings, all reads/writes in typed transactional scope, affine transaction state/rollback/unknown outcome, tenant RLS/role enforcement, retry-safe idempotency/outbox and database-aware proof assumptions. All remaining database execution gates planned.

0.22 actual partial requirements40–42, 57–58: offline compiler-derived strict scalar/nominal/Optional schema and generated constraint DDL, deterministic artifact hashes and real PostgreSQL17 checks. No runtime query, transaction, connection/pool, RLS, migration or database formal proof claims.

0.23 partial evidence for sections 44–45/47/52/58: compiler-resolved restricted typed read SQL and separate binding/projection metadata, explicit read-only transaction requirement, external actual PostgreSQL parameter tests. No runtime execution/capability/transaction enforcement; remaining database gates planned.

0.24 partial evidence for 40, 44–45, 47–48, 52, 57–58: optional trusted-host Rust libpq verified TLS/SCRAM bound SELECT and exact typed decode, fresh READ ONLY transaction with exact commit/rollback and restricted-role checks, actual PostgreSQL17.12 TLS1.3 fixture. No native Xeo application database capability, owned language transaction handles, writes, pooling, full schema compatibility, RLS or production qualification. See [runtime](../specification/postgresql-runtime.md).

0.25 partial actual evidence for 7–10, 40, 44–45, 47–48, 52, 58: a closed checked integer query invocation compiled to static Linux x86-64 machine code; dedicated scoped manifest, optional trusted host broker, actual verified TLS read-only transaction, exact fixed IPC, mandatory native seccomp and result comparison. No application-source result values/general query functions, writes, pooling, RLS, formal database proofs or production qualification. See [native assertion](../specification/postgresql-native-assertion.md).

0.26 partial actual evidence for 4, 7–10, 40, 44–45, 47–48, 52, 58: actual committed typed scalar or absence represented as ordinary native Optional with exact nominal identity, compiler-checked pure handler under existing pipe-only broker isolation and read-only transactions. Native arithmetic/branches/match, no host evaluation, no arbitrary SQL. General query expressions, writable transaction ownership, pooling, RLS, formal database proofs and production qualification remain planned. See [native handler](../specification/postgresql-native-handler.md).

0.27 partial actual evidence for 40, 44–45, 47–48, 52, 58: closed compiler-derived INSERT, separate exact bound parameters, immutable host approval of two ordered distinct plans, actual PostgreSQL READ WRITE transaction, confirmed rollback before original error or distinct unknown errors, actual unique/FK/CHECK/permission/zero-row and connection-loss tests including COMMIT interruption. This is trusted host Rust API, no native write capability/general DML/transaction handle, pooling/RLS/concurrency proof or production claim. See [atomic write pair](../specification/postgresql-write-pair.md).

0.28 actual partial evidence for 7–10, 40, 44–45, 47–48, 52 and 58: explicit closed native two-INSERT scope, separate writer manifest, exact literal types, actual bound SQL in one READ WRITE transaction, native protocol receipt distinguishes confirmed commit/rollback/unconfirmed; actual native child termination after DB dispatch cannot turn confirmed commit into apparent rollback. No dynamic/general transaction handles, typed catches within transaction, retries, pool/RLS or production proof. See [native transaction](../specification/postgresql-native-transaction.md).

0.29 actual partial evidence for 4, 6, 7–10, 40, 44–45, 47–48, 52, 58: closed native rollback catch route only upon confirmed PostgreSQL rollback, ordinary checked native enum stage/reason handler, no database mutation or retry from handler, nonzero handled outcome not commit, unknown/unconfirmed/commit bypass, real all seven reasons and native receipt-loss tests. No general exception/owned transaction API, nested rollback-only caught errors, dynamic DML, pooling/tenant RLS or database proof. See [rollback handler](../specification/postgresql-rollback-handler.md).

0.30 actual partial evidence for 5, 6, 40, 47–50, 52 and 58: separate trusted-host move-only write handle, two immutable approved INSERT plans, immediate checked rollback and discard for any operation error including bind/type failure and extra op, sticky failure cannot issue additional SQL or COMMIT even if caught, consuming resolution and no Clone compile-fail tests, actual rollback and session absence observed while poisoned handle remains alive before consuming commit. Native Xeo-language mutable transaction capability, general DML, pooling, in-scope source catches, tenant RLS and formal proof remain planned. See [owned rollback-only](../specification/postgresql-owned-transaction.md).

0.31 actual partial evidence for 5, 6, 40, 44–45, 47–50, 52 and 58: staged native explicit transaction phases and second-statement inner rollback catch, actual consuming poisoned host commit refusal after successful catch, healthy exact-two only on final request, phase loss before commit explicit rollback, confirmed vs uncertain database outcomes. See [semantics](../specification/postgresql-staged-transaction.md) and [release gate](../validation/milestone-0.31.md). General DB transaction types, wider DML, RLS, pooling and outbox are not complete.

0.32 partial actual evidence for 5, 40–45, 47–50, 52, 53 and 58: compiler-resolved sealed lookup requiring separate exact read-write approval; one PostgreSQL serializable connection for actual checked nominal lookup result and dynamic typed INSERT, irreversible rollback-only operation error and commit unknown; actual coordinated SSI conflict returns typed 40001 and leaves no partial mutation. General source dataflow, database invariant verification, broader DML, pooling and RLS are incomplete. See [mixed transaction](../specification/postgresql-mixed-transaction.md).

0.33 partial actual evidence for 4–7, 40, 44–45, 47–50, 52–53, 58: true native checked scalar computation from actual typed PostgreSQL lookup to dynamic bound INSERT in one approved serializable transaction; deliberate native overflow forces explicit rollback, actual SSI and native loss before/after commit tested. General database contracts, transaction sequencing, tenant isolation and outbox not complete. See [native dataflow](../specification/postgresql-native-mixed.md).

0.34 partial evidence for 5, 40, 44–45, 47–50, 52, 53 and 58: one generalized optional trusted-host owned transaction engine, immutable ordered 2–16 compiler-sealed operations, real read-your-own-write and checked dynamic parameter binding, explicit repeated steps, per-index typed failure rollback-only. General native source, pooling, tenant RLS, outbox and formal DB proof remain incomplete. See [general plan](../specification/postgresql-transaction-plan.md).

0.35 partial evidence for 4–7, 40, 44–45, 47–50, 52–53, 58: generalized native linear exact ordered transaction compilation (2–16 approved operations), immutable nominal/scalar typed slots and real native calculation, dynamic bound arguments at arbitrary positions including lookup keys, proof by actual fixtures of read-own-writes and rollback after late trap following two writes, actual SSI and uncertain commit. General database correctness proof, tenant-specific authorization/RLS, pooling and outbox still incomplete. See [native ordered plan](../specification/postgresql-native-ordered-plan.md).

0.36 partial actual evidence for 40–43, 47, 54, 57–58: compiler tenant scope nominal UUID annotations, tenant-first composite primary/unique/FK/index, actual PostgreSQL ENABLE/FORCE RLS paired role-bound policies (not user GUC), v5 stored metadata and denial of generic executable plans; actual two isolated role tests for read/write, composite association, duplicate within tenant, role/DDL/row_security bypass, extra permissive policy. Runtime tenant authorization and live policy drift checks remain planned. See [tenant schema](../specification/postgresql-tenant-schema.md).

0.37 partial actual evidence for 40–45,47–50,52,54,57–58: distinct sealed tenant lookup/INSERT, explicit trusted host tenant approval with derived actual role, fixed verified live catalog/role/grant/policy/constraint/index/internal FK trigger gate and exact tenant binds, actual cross-tenant lookup/foreign-key/mutation and deliberate live schema drift denials; recover after restored prerequisites. No native tenant source, historical data audit, general formal proof, pooling or migration claims. See [tenant runtime](../specification/postgresql-tenant-runtime.md).

0.38 partial actual evidence for 4–7,40,44–45,47–50,52,54,57–58: dedicated native tenant ordered plans, mandatory sealed authority marker and trusted manifest UUID/role derivation, authority words zero native IPC/no source override; actual same source under two tenant roles sees isolated values, late FK/missing/arithmetic rollback and actual schema/role drift/SSI/child loss before mutation. General authentication, pool/RLS admin/access model and formal correctness proof still incomplete. See [native tenant plan](../specification/postgresql-native-tenant-plan.md).

0.39 partial actual evidence for 47–52,54–56,58: lazy bounded synchronous exact-approved tenant pool, exclusive ownership and queue deadline/overflow/order, actual same PostgreSQL PID reuse after reset and confirmed COMMIT, fresh tenant catalog/transport gate, actual two active connections cap, active/idle loss disposal, shutdown/expiry and separate tenant pools. Async, fleet-wide/serverless and credential rotation not delivered. See [tenant pool](../specification/postgresql-tenant-pool.md).

0.40 partial actual evidence for 40–43, 54, 57–58: deterministic sealed schema comparison, risk classification, hashed content-addressed additive-only migration artifacts; actual ordinary and tenant PostgreSQL fixture application preserving rows/constraints/policies and matching freshly generated target catalog. No live execution, migration credentials/history or production claim. See [migration planning](../specification/postgresql-migration-plan.md).

0.41 partial actual evidence for 40–43,47–48,52,57–58: explicit reviewed ordinary additive migration, separate restricted migration owner, hardened actual TLS, live role/catalog/history and lock checks, read-only status, bound transactional history append and exact replay verification. No tenant migration application, automated history adoption, or production approval. See [migration runtime](../specification/postgresql-migration-runtime.md).

0.42 partial actual evidence for 7–10,40,47–52,54,57–58: live ordinary PostgreSQL17 application role gate covering five host and supported native paths, actual rejection of ownership/extra grants/grant options/membership/replication/tenant-profile misuse with unchanged data and confirmed rollbacks, actual raw app DDL denial. Separate migration/tenant profiles unchanged; no general authorization proof. See [ordinary role guard](../specification/postgresql-application-role.md).

0.43 partial actual evidence for 40–43,47–48,52,54,57–58: explicit reviewed tenant additive migration/status, separate non-tenant owner with actual FORCE RLS/policies/composite catalog before and after, DDL/history one transaction, both tenants isolated and old runtime schema rejected/new accepted. No destructive operations, full tenant ACL audit, rolling schema or production proof. See [tenant migration](../specification/postgresql-tenant-migration.md).

0.44 partial actual evidence for 40,41,44–45,47–48,52–53,58: dedicated sealed typed enqueue and event/idempotency UUIDs, actual live exact role/table shape and locks, atomic same-transaction business/event writes, real duplicate/poison rollback and before-commit invisibility, generic reserved-table denial. No external effects, dispatcher, native or tenant outbox, exact-once or generalized proof. See [outbox](../specification/postgresql-outbox.md).

0.45 partial actual evidence for 5,40–45,47–48,52–53,58: opt-in fixed outbox ledger, exact separate dispatcher privileges, committed claims only, bounded actual lease attempts, unique token and consuming matched acknowledgement, stale/expired rejection and recovery, concurrent claims and actual lock-wait fresh timestamp tests. No external effect execution, tenant/native dispatcher, or universal exactly-once proof. See [outbox delivery](../specification/postgresql-outbox-delivery.md).

0.46 partial actual evidence for 4–10,40–45,47–48,52–53,58: dedicated native outbox plan with checked business dataflow and mandatory final sealed enqueue, exact distinct broker manifest/domain, actual native duplicate rollback and native child loss after both statements before COMMIT, real precommit invisibility and producer-only v8 schema, prior profile artifacts unchanged. No native delivery or tenant outbox, external network effects or exactly-once claim. See [native outbox](../specification/postgresql-native-outbox.md).

0.47 partial actual evidence for 40,42,44–45,47–48,52–53,58: compiler exact static bound primary-key UPDATE, distinct host approval and exact effective column grants, live target catalog/locks, one-row update and actual zero-row/unique/40001 whole-transaction rollback, ownership and no mutation on drift. No native/tenant/outbox update or generalized concurrency proof. See [UPDATE](../specification/postgresql-update.md).

0.48 partial actual evidence for 4–10,40–45,47–48,52–53,58: distinct native UPDATE plan, real typed lookup/calculation/update, scoped exact column rights via v10 broker, actual one-row update and typed zero/unique/SSI/native child/trap rollback, earlier profile encodings retained. No tenant/outbox/optimistic version, arbitrary SQL or universal proof. See [native UPDATE](../specification/postgresql-native-update.md).

0.49 partial actual evidence for 4,40,41,44–45,47–48,52–54,57–58: opt-in sealed version CAS, exact expected nominal parameter, checked generated increment and persistent marker guard, distinct zero/missing conflict, actual full rollback in stale/missing/overflow/40001 and exact scoped grants. No generalized monotonic correctness proof, native/tenant CAS or arbitrary external writes guarantee. See [version](../specification/postgresql-version.md).

0.50 partial actual evidence for 4–10,40–45,47–48,52–54,57–58: native typed optimistic version scope with exact nominal expected slot, compiler-only checked increment, dedicated v11 broker and actual live marker/column grants, typed status95 conflict rollback, actual max/child loss/40001 rollback and prior wire artifacts unchanged. No universal version or concurrency proof. See [native CAS](../specification/postgresql-native-version.md).

0.51 partial actual evidence for 4,11,21–23: genuine exact symbolic affine wide-integer proof with explicit admitted domain factors, nonempty preconditions, checked intermediate widths, verified concrete counterexample or explicit refusal, mandatory native precondition enforcement, independent canonical read-only evidence integrity and native differential checks. No proof of machine code, DB concurrency or unrestricted SMT semantics. See [affine contracts](../specification/affine-contracts.md).

0.52 partial actual evidence for 4,11,21–23,40,44–45,47–48,52–53,58: verified calculation-only native transaction profile, mandatory proven integer ensures, exact source-and-proof bound evidence, native precondition gate integrated with consuming DB rollback. No proof of live DB values, financial conservation across concurrent writers, backend correctness, or external effects. See [verified native plans](../specification/postgresql-native-verified.md).

0.53 partial evidence for 4,11,21–23,40,44–45,47–48,52–53,58: native two-operand proved calculations with exact prior typed slots, independent admitted domains and rollback on either rejected value. No relational precondition or live transaction invariant proof. See [verified pairs](../specification/postgresql-native-verified-pair.md).

0.54 partial evidence for 4,11,21–23,40,44–45,47–48,52–53,57–58: verified calculation output consumed in an actual native optimistic CAS, distinct profile, compiler-only version increment, existing actual DB authority and marker checks. No general proof of DB row identity or conservation. See [verified CAS](../specification/postgresql-native-verified-version.md).

0.55 partial evidence for 4,11,21–23,40,44–45,47–48,52–54,57–58: exact same-row static primary key and direct version slot, syntactic checked return field ancestry for each CAS, no repeated canonical row writes, separate wire and evidence. No general concurrent invariant proof. See [strict row provenance](../specification/postgresql-native-verified-row.md).

0.56 partial evidence for 4,11,21–23,40,44–45,47–48,52–53,57–58: mathematically checked two-row balance conservation under exact admitted input domains and structurally verified distinct same-table CAS, actual atomic transaction execution with separate failure outcomes. No general database/concurrency theorem. See [verified conservation](../specification/postgresql-native-verified-conservation.md).

0.57 partial evidence for 4,11,21–23,40,44–45,47–48,52–53,57–58: exact actual typed value/version bind validation and readback total equality before commit, synthetic adversarial checker tests, actual independent PostgreSQL transaction checks. No global DB/engine/concurrency proof. See [runtime checks](../specification/postgresql-native-verified-conservation-checked.md).

0.58 partial evidence for 4,7–10,40,44–45,47–48,52,58: compiler declares exact external scalar types and bind positions, restrictive manifest signatures, trusted protected input snapshot and strict typed parsing, parameter-only binds and actual transactional rollback. No generic application runtime or dynamic SQL. See [native input](../specification/postgresql-native-input.md).

0.59 partial evidence for 4,7–10,40,44–45,47–48,52,58: exact declared native integer input, checked reciprocal width/encoding, immutable slot and native arithmetic result to sealed INSERT; actual overflow rollback. No ordinary input escape hatch or verified-input proof claims. See [computed input](../specification/postgresql-native-input-computed.md).

0.60 partial evidence for 4,7–11,21–23,40,44–45,47–48,52–53,58: strict explicit external native integer source with mandatory checked-IR contract and structural evidence, actual native prerequisite gate before result bind and rollback on excluded input. No general DB/concurrency proof. See [verified external input](../specification/postgresql-native-input-verified.md).

0.61 partial evidence for 4,7–11,21–23,40,44–45,47–48,52–53,58: two approved externally validated native integer slots, exact distinct initial phases, mandatory checked typed-IR calculation contract and actual transactional rollback when either operand is excluded. See [verified pair input](../specification/postgresql-native-input-verified-pair.md).

0.62 partial evidence for 4,11,21–23: exact symbolic clipped integer domain under a direct parameter order predicate, checked affine extrema and intermediate widths, mandatory actual native original guard and explicit source-bound evidence. No SMT/general native/DB correctness proof. See [relational affine contracts](../specification/relational-affine-contracts.md).

0.63 partial evidence for 4,7–11,21–23,40,44–45,47–48,52–53,58: explicit new relational checked proof in ordinary native paired external inputs, exact structural proof/authorization and actual transactional precondition rollback. No general DB invariant/CAS proof. See [relational input](../specification/postgresql-native-input-relational.md).

0.64 partial evidence for 4,7–11,21–23,40,44–45,47–48,52–54,57–58: actual native proved dynamic row subtraction, immutable same typed external key, observed version and balance, exact runtime checks before CAS and commit. No generalized concurrent invariant proof. See [dynamic relational debit](../specification/postgresql-native-input-relational-row.md).

0.65 partial evidence for 4,11,21–23: exact upper-sum clipped unsigned integer domain for a direct total type-max-minus-parameter predicate, checked affine extrema, intermediate widths, actual original native gate and v5 evidence. No SMT/general DB theorem. See [sum relation](../specification/sum-relational-affine-contracts.md).

0.66 experimental evidence: exact typed dynamic two-row shared-amount conservation, static approved plan and parameter bounds, independent actual runtime key/version/SET/readback and wide total checks, confirmed rollback on failure, no automatic retry. This is not general financial, tenant authorization or database correctness proof; see the 0.66 transfer profile.

0.67 experimental evidence: native read-only ordered dependent queries, exact type/cardinality and schema validation, effective mutation-grant denial, one owned actual repeatable-read snapshot and confirmed commit/child-receipt-gated CLI scalar. The trusted internal API observes values during the transaction; no broad authorization or arbitrary query/result support. See the 0.67 read profile.

0.68 experimental evidence: exact approved Optional cardinality, real zero-row decoded absence and non-null scalar presence, canonical independent tagged native representation, mandatory typed exhaustive handler, SQL/shape/transport failure distinct from absence, same read-only and commit-gated CLI semantics. See the 0.68 optional read profile.

0.69 experimental evidence: required named multi-field projections with exact order, logical type and nonnull shape, sealed record-versus-scalar read approval, canonical bounded actual row decoding/native struct ABI and explicit confirmed-commit scalar result. No nullable/list or general user authorization guarantee. See the 0.69 record read profile.

0.70 experimental evidence: exact nullable named struct fields, SQL NULL decoded only in declared Optional fields, distinct required-row missing error, explicit exhaustive nullable-field match on every return path, canonical bounded native aggregate and same read-only commit-gated scalar. No arbitrary rowset or general user authorization guarantee. See the 0.70 nullable record read profile.

0.71 partial evidence for core types, memory safety and native deployment: exact fixed array types/initialization, bounded flattened layout, ordinary aggregate ABI, native unsigned bounds check before indexing and base evaluation snapshot, current unsupported operations rejected. See [fixed arrays](../specification/fixed-arrays.md).

0.72 partial evidence for ownership, cleanup, OS capability and runtime memory: real bounded anonymous non-executable native mapping, generation/occupancy/size checked affine local handles, fully initialized copied payload and deterministic scope/exception reclamation, no post-sandbox memory syscall authority. Optional GC and broader inferred lifetimes remain planned. See [owned heap](../specification/owned-heap.md).

0.73 partial evidence for lifetime inference and ownership integration: bounded nonescaping local shared/exclusive last-use loans, structured backward liveness through branches, loops and conservative exceptional successors; 43 independent actual tests. General lifetimes, heap/reference borrowing and optional GC remain planned. See [inferred local loans](../specification/inferred-local-loans.md).

0.74 partial evidence for optional managed memory: explicitly approved fixed RW non-executable mapping, exact compiler-registered lexical roots, checked generation handles, precise reachability, unreachable cycle reclamation and separate exhaustion/invalid status. 38 independent real native/negative graph tests. No general GC, heap/resource mixing, arbitrary managed type or formal memory-safety proof. See [managed GC](../specification/managed-gc.md).

0.75 partial evidence for typed managed graph memory: exact nominal identity, deterministic read-only type descriptors and root tags, homogeneous checked edges, canonical payloads, bounded precise tracing and legacy byte parity. 49 independent native/negative cases. No general managed object model, call-stack maps, concurrency or resource finalizers. See [typed managed GC](../specification/typed-managed-gc.md).


Experimental 0.87: [bounded typed two-field POST](../specification/http-uint-json-pair-post.md), native 1,061-case independent acceptance; no general JSON parser or new network capability. [NAT gateway](../specification/gateway.md) is a separate planned Systems profile, not implemented.
