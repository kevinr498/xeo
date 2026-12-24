# Xeo Security Charter and Acceptance Gates

**Security is enforced by the language, not entrusted to the developer.**

This is a normative target charter, not a certification or a list of already shipped guarantees. The easiest supported way to build a Xeo application should also be the safest. Security cannot depend on remembering an optional linter, middleware, sanitizer or configuration switch.

Every supported capability must have compiled enforcement, a tested runtime boundary where applicable, and explicit failure behavior. Unsupported capabilities and syntax fail closed. A warning, placeholder, mock or optimistic documentation cannot substitute. This charter complements the threat model, capability algebra, database-integrity and verification specifications, and original requirements traceability map. Feature-specific versioned specifications define the admitted scope; unsupported remainder is a release gate, not a silently weakened guarantee.

## 1. Guarantees and trust boundary

Distinguish static restrictions, formal proofs under stated assumptions, runtime checks, independently tested behavior, trusted assumptions, unsupported properties and unresolved obligations. These are not interchangeable. Proof of typed IR does not prove machine-code correctness. A capability, role or authentication check alone does not establish business-level authorization.

The trusted computing base includes the compiler, verifier, toolchain, linker, kernel, deployment policy, trusted runtime adapters, cryptographic providers and database implementation as applicable. A malicious host root or hypervisor, compromised trusted toolchain, and unspecified hardware side channels are outside current assurance claims. Version threat assumptions and target-specific limitations.

Bind build reports to exact source, executable, target, compiler/profile version, effective permissions and proof evidence. Mutable reports cannot grant authority. Claim signing/attestation only when implemented. Deployment policies can narrow compiled permissions, never expand them. If enforcement cannot initialize, stop before application code. Development, testing, benchmarking and optimized production cannot disable baseline invariants.

Diagnostics must identify the requirement, source span, actual and expected scope or type, and safe correction. No unrestricted any, unchecked casts/pointers, ordinary unsafe blocks, generic ignore/allow-all, ambient capabilities, executable SQL strings or unenforced proof badges.

## 2. Normative security requirements

### XE-MEM-01 — Initialized and checked values

Every accessible value is statically typed and definitely initialized. No implicit null, unchecked narrowing or uninitialized state. Optional presence and typed errors are explicit, with exhaustive matching and absence distinct from failure. Check arithmetic, offsets, array bounds and size calculations unless soundly proven safe; named wrapping and saturating operations have separately specified contracts.

### XE-MEM-02 — Ownership and resource lifetime

References remain valid through their uses; enforce shared/exclusive aliasing, nonescaping inferred lifetimes, no use after move, double release, dangling references or unauthorized cross-thread use. Owned resources have deterministic lexical, return and supported recoverable-error cleanup. Reject unproven transfer or unwind paths. Fatal process/OS/hardware termination is not language-level cleanup.

### XE-MEM-03 — Bounded allocation and optional GC

Enforce explicit allocator/GC budgets, validated handles, exact roots, bounded traversal and retention of reachable data. No arbitrary pointer arithmetic, executable heap or unlimited growth. GC is opt-in and separately linked; deterministic ownership of sockets, files, DB transactions and credentials cannot depend on managed finalizers or hidden external effects. Concurrency requires proven or independently validated synchronization, root and safepoint rules, cancellation and race safety before support. A heap budget is not a total-process memory, CPU or time limit.

### XE-CON-01 — Secure concurrency

Checked ownership transfer and explicit synchronization. Bounded task/queue lifetimes, backpressure, deadlines, cancellation and cleanup. Child tasks cannot outlive authorized scope without a managed transfer. No automatic retry of non-idempotent effects. No race-freedom claim for unsupported shared-memory or foreign code.

### XE-CAP-01 — Deny ambient authority

Deny filesystem read/write/enumeration, network and DNS, listeners, environment, subprocesses, devices, IPC/shared memory, dynamic libraries/FFI, credential providers, executable self-modification, generated machine code and privilege changes unless specifically and securely authorized.

Exact manifests, unforgeable typed capabilities and OS restriction are all needed. Inherited descriptors, brokers, startup, resolution and redirects are authority boundaries. Listen permission does not open a firewall or imply public binding/general network access/egress. A dependency only receives explicit attenuated authority and cannot silently elevate. Scope host/IP/protocol/port/interface, path/operation, identity, deadline and budget. Runtime path, destination and descriptor validation cannot be substituted by a static string check or syscall-number filter alone.

### XE-IN-01 — Native untrusted data

External bytes start untrusted: HTTP, files, CLI, env, IPC, external APIs, foreign data and database results. Require Untrusted<T> or an equivalent explicit typed boundary and named validators. Bound size before parsing. Validate exact schema, types, widths, canonical encoding, multiplicity, nullability and authorization independently. A format check is not authorization; authentication is not tenant/record access; integrity is distinct from confidentiality. Never turn value data into executable statements, identifiers or command structure by interpolation.

### XE-IN-02 — Context-specific safe sinks

Require distinct safe values for SQL parameters and validated identifiers, HTML text/attribute/URL/JS contexts, HTTP headers, filesystem components and paths anchored to authorized directories, structured executable/argv (no implicit shell), log fields and destination URLs. No implicit transfer of validation between contexts, universal sanitizer or ordinary dangerous conversion. Canonicalize according to protocol, reject ambiguity or double decoding, recheck sink constraints.

### XE-SEC-01 — Native secret protection

Secret<T> cannot implicitly be printed, debug-formatted, logged, serialized, included in error/crash/telemetry or frontend assets, or sent through HTTP/IPC/other sinks. Disclosure requires explicit authorized purpose and destination. Default redaction, separately scoped credential providers, rotation, short-lived credentials and minimal copying. Clear bounded owned secret buffers with reviewed non-elidable clearing where feasible; no universal erasure claim for copies, caches, spill, allocator, transport or side channels. Use established audited cryptographic and constant-time sensitive comparison primitives, not custom crypto; arbitrary application code is not assumed constant-time.

### XE-WEB-01 — Secure native HTTP

Public production endpoints require authenticated TLS and approved protocol/cryptography, no downgrade, and certificate/hostname validation where applicable. Local-only plaintext is a separate explicit profile, never implicitly public. Every route has explicit public/protected policy; protected requests require actual authentication and record/tenant authorization.

Bound headers/body/request counts/lengths/framing before work, enforce deadlines, connection/concurrency/rate/queue budgets, slow-client protection and backpressure. Reject ambiguous framing, conflicting length/transfer encoding, smuggling, unsafe Host/redirect and encoded traversal. Deny CORS by default, explicitly allow origins/methods/headers. Secure HttpOnly appropriate SameSite cookies, CSRF for ambient-cookie auth, context escaping, restrictive CSP and security headers. No unauthorized route/asset fallback or internal stacks/secret logs. On every outbound hop validate URL, resolved destination, TLS and redirects against permissions (SSRF). Bound decompression ratio/bytes/time/nesting and multipart/upload limits.

### XE-DB-01 — Secure native PostgreSQL

Compiler-integrated schemas and closed typed query/SQL AST generate exact parameterized statements. No executable SQL strings or ordinary/Hardened raw SQL escape; typed projection, nominal identifiers, validated identifiers, strict cardinality/null/type/range/encoding.

Every operation is in an authorized owned transaction, reads included. Roll back before confirmed failure is exposed, sticky rollback-only after caught failure, consume transaction on resolution, distinguish unknown COMMIT/unconfirmed rollback/receipt loss; never silently replay uncertain writes. Verify schema and role assumptions; separate elevated migration identity, explicit risk review and history/locking; no destructive startup migration. Database-level RLS, tenant authorization and tenant-aware keys/relationships; no arbitrary role/tenant setting; exact role/grants and live catalog drift checks.

Verified TLS/SCRAM/CA/hostname, no weaker fallback. Bounded pools keyed by identity with deadlines, reset/verify session and tenant context; discard unresolved/poisoned connections. Per-instance pool cap is not fleet capacity. Prepared/bulk operations retain same invariants. EXPLAIN ANALYZE and executing diagnostics require separate authority. Outbox/idempotency for external effects after actual commit; at-least-once is not universal exactly-once.

### XE-BUILD-01 — Secure supply chain and hygiene

Immutable package identity/content, locked deterministic resolution, cryptographic integrity/signatures/provenance against approved keys and namespaces, vulnerability/license policy, SBOM and reproducibility. No arbitrary install/build scripts. Sandboxed builders; explicit attenuated dependencies/build capabilities; no automatic elevation. Offline/locked/frozen CI, protected credentials and no hidden artifact leakage. Vulnerability status is time-dependent, not proof of zero vulnerabilities. Remove provably unused imports/dependencies/reachable graph respecting conditional builds/tests/targets/generated code; nonmutating CI and approval for destructive source changes.

### XE-BIN-01 — Executable hardening

Actual target-specific mitigation report: immutable code, nonexecutable writable stack/data/heap, no writable-executable segments/maps, validated format/load/entry/section rules, syscall architecture and full argument checks, restricted descriptors, effective kernel permission testing, fail-closed startup. Inspect runtime permissions, inherited process personality and platform behavior; ELF metadata alone does not prove W^X.

Implement and verify PIE/ASLR, canaries, CFI/PAC, RELRO, CET and allocator defenses where appropriate. Report presence or absence, not desired settings. Current static non-PIE Linux ELF does not support blanket PIE/ASLR, CFI, stack-protection or relocation-hardening claims. macOS, Windows, WebAssembly and serverless isolation require validated target-specific enforcement; unsupported target guarantees refuse execution, not silently weaken Secure.

### XE-VER-01 — Mandatory formal assurance

Express security invariants for arithmetic, authorization, tenants, state transitions, ownership and transaction integrity. Distinguish required proofs and explicitly runtime-checked contracts. Failure, timeout, unknown and unsupported proof obligations must never silently downgrade to a runtime check or verified badge; required proof fails build. Normal builds enforce declared obligations. Emit exact property/mode, proof assumptions, solver/checker versions, source/IR/artifact binding and runtime checks; independently checked proof certificates when supported. Model concurrency, isolation, external writers, schema and authorization; never infer actual DB or machine-code correctness solely from in-memory IR.

## 3. Proposed security profiles

These are target policies, not universal current CLI flags.

| Profile | Requirements and refusal boundary |
|---|---|
| Secure (default) | Mandatory baseline type, memory, capability, effect, runtime and declared-contract checks. Denied ambient authority; exact permissions. Unsupported enforcement or failed obligation refuses compile/start. |
| Hardened | Secure plus stricter dependency, trust-boundary, public-service, supply-chain and target mitigation policies. No unrestricted raw SQL, unsafe code, dynamic execution or insecure fallback. |
| Verified | Secure plus mandatory proof coverage for selected operations/invariants under explicit assumptions, optionally composed with Hardened. Required unproved obligations reject; retain runtime checks unless proven safely redundant. |
| Systems | Separate explicitly authorized low-level trusted-boundary components, narrow audited interfaces and independent review. Never application-wide unchecked access, unrestricted unsafe or any. |

Stronger profiles add restrictions and obligations, never weaken Secure.

## 4. Independent adversarial acceptance

Map stable IDs to exact code path, target, positive example, compile-fail cases, independent actual-runtime negative cases, assumptions, artifact/evidence hashes and result counts. Native hardware is required for actual kernel claims. Cross-assembly/emulation only establish tested scope. Fuzzing, stress and differential testing provide evidence, not proof; minimized failures become regressions.

Maintain scope-specific P (planned), E (experimental implemented), T (independently tested), F (formally proven exact property under assumptions), U (unsupported). T and F are separate. Missed required negative tests block the claim. Explicitly refuse unsupported behavior.

The baseline began with the local 0.77 Linux x86-64 build, with later scoped additions explicitly identified in this table and their versioned specifications. This is not a statement of the public release or separate ARM preview status.

| ID | Required independent positive and adversarial gates | Baseline implementation scope |
|---|---|---|
| XE-MEM-01 | Width extrema, overflow/divzero/min÷−1, conversions, OOB, initialization, nominal mismatch, Optional absence, exhaustiveness, native arithmetic differential oracle. | E/T fixed-width, nominal, Optional/Result, finite arrays; no comprehensive memory proof. |
| XE-MEM-02 | Duplicate/moved owner, aliasing through branch/call/loop/finally, invalid/stale refs and handles, escapes, cleanup/rebind/return, partial expression traps, ABI and frame bounds, cancellation when supported. | E/T bounded local loans, affine scalars, arena, owned heap transfer/access; general regions and concurrent resource cleanup P. |
| XE-MEM-03 | Exact capacity/startup denial, effective maps NX/W^X, forbidden syscall probes, live and dead aliases/cycles, precise root liveness, stale/malformed handles, type/edge mismatch, pressure, resource-mixing fail. | E/T bounded HeapBox and optional single-thread typed scalar graph; general/concurrent GC P/U. |
| XE-CON-01 | Race/alias compile failures, queue/task saturation, cancel/deadline/fault at every resource state, deterministic cleanup/no orphan/replay. | P/U native general concurrency. |
| XE-CAP-01 | Actual denied syscall/architecture/full-width FD, startup failure, wrong port/destination, DNS/redirect/mapped IPv6, inherited FD, path/symlink/rename race, env/process/device/dynamic code, dependency attenuation/tamper. | E/T restricted Linux console/local listener/HTTP/pipe broker and memory profiles; generic capability/fs/egress/process/package P/U; ARM separately gated. |
| XE-IN-01/02 | Bounded decoder fuzz, malformed/duplicate/truncated/oversize/NUL/UTF8/schema input, cross-context type rejection, bound SQL injection remains value, disallowed command/path/identifier, actual DB cardinality/NULL/type/range mismatch. | E/T exact bounded DB typed external input/result, 0.80 sealed decimal validation and 0.82 sealed printable-ASCII HTML text-context output and 0.83 bounded one-pass query-to-HTML text endpoint, and 0.84 bounded canonical UInt64 query/native handler/JSON scalar and 0.85 closed pure scalar handler graph and 0.86 bounded canonical UInt64 JSON POST body validation; general Untrusted/context-safe types P/U. |
| XE-SEC-01 | Compile-fail print/log/serialize/frontend disclosure, unauthorized sink, redacted diagnostics/crash/telemetry, rotation/provider failure, artifact leakage check and constant-time primitive review. | E/T scoped broker secret-file/redacted diagnostics and 0.81 sealed fixed32 equality-only source profile with verified nondumpability and bounded clearing; general Secret/information-flow and broader primitive assurance P/U. |
| XE-WEB-01 | Real TLS incorrect cert/hostname/downgrade, differential framing/smuggling/path/Host/CORS/CSRF/cookie, limits/slow-client/decompression/rate/deadline/SSRF/auth, unauthorized fallback/secret leak, real concurrency stress. | E/T narrowly bounded local literal/static HTTP1.1, fixed embedded routes and 0.83 fixed text query/escaped response and 0.84 single pure typed numeric handler and 0.85 bounded acyclic helper graph and 0.86 exact typed POST body; production TLS/general routes/middleware/outbound P/U. |
| XE-DB-01 | Actual PG TLS/role/schema/column/nominal/OID/NULL/cardinality errors, injection/unauthorized write/DDL, cross-tenant/RLS/FK bypass, rollback-only/unknown commit/serialization/version conflict, pool reset/forged receipts, migration drift/lock, outbox stale claim/idempotency, bulk same guards. | E/T bounded sealed actual PG17 profiles, role/tenant/catalog checks, ordered tx/pool/migration/outbox/typed input/result excerpts. General ORM/async fleet/production and database proof P/U. |
| XE-BUILD-01 | Tampered package hash/signature/namespace/lock, install-script escape, capability expansion, vulnerability policy denial, two clean offline builds, generated SBOM and secret audit. | E/T source/artifact hashes and minimal inventory; package/provenance/SBOM/build sandbox/hygiene P/U. |
| XE-BIN-01 | Exact format/entry/segments/stack, actual /proc mappings, inherited personality and startup failure, denied memory/syscall probes, target-specific measured PIE/ASLR/CFI/canary/RELRO, explicit tamper/host assumptions. | E/T restricted static x86 ELF and narrow runtime mappings; extended all-profile effective hardening and stronger mitigations P/U. ARM separately tested. |
| XE-VER-01 | Finite/affine independent valuation/extrema and real native precondition traps, false/vacuous/unknown/unsupported obligations reject, actual DB mismatch/conservation/rollback, source/IR/artifact tamper, compiler differential. | E/T/F exact admitted finite/affine typed IR properties under stated assumptions only; general machine/memory/concurrent/DB proof P/U. |

## 5. Roadmap priorities and release control

1. **P0: Hardening and honesty.** Adopt stable requirement IDs, accurately report scope and proof/runtime status, teaching diagnostics, refuse unsupported rights. Test effective W^X and fail-closed startup across every native profile, not just heap/GC; document actual platform mitigations. Continue checked memory and bounded native ARM preview. Prioritize the smallest real typed untrusted/secret input boundaries before general network/process/FFI.
2. **P1: Secure interfaces.** Expand OS capability algebra, typed filesystem/network/credential brokers and context validation. Structured bounded concurrency and resource cancellation. Broader PostgreSQL typed queries and actual role/RLS/transaction/session enforcement. Native HTTP route policy/parser/budget/TLS on isolated fixtures before public exposure. Source-to-sink tests precede convenience APIs.
3. **P2: Supply chain and proof depth.** Package signatures, locks, provenance, sandbox, SBOM and hygiene; additional platforms/ARM parity, independently reviewed native exploit mitigations, general proof and compositional verification. Production web, full-stack browser, fleet pools and production readiness are gated by actual independent security review, reproducibility and threat/TCB documentation.

**Release rule:** never advance a feature because a demo works. Require exact scope, implementation, independent adversarial evidence, supported target and refusal tests, prior profile regression and source/artifact binding. Resolve findings or block the claim. Do not publish blanket unhackable, all SQL injection impossible, memory safe on all platforms, formally verified, or production-ready claims without precise scope/evidence. Security enforcement remains active during performance benchmarks.
