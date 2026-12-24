# Toolchain, package management and artifacts

Target CLI and compiler: `xeoc` compiles, `xeo` unified user-facing. Bootstrap must provide actual supported `xeo build hello.xeo` and native output; other commands are future until working. CLI command family:

```
xeo init
xeo new
xeo run
xeo build [--release] [--size|--speed] [--locked|--frozen]
xeo check
xeo test
xeo verify
xeo tidy [--check|--dry-run]
xeo fmt
xeo add package
xeo remove package
xeo update
xeo audit
xeo inspect
xeo bench
xeo doc
xeo publish
xeo clean
```

Stable diagnostic IDs, source ranges, related spans, useful human suggestions and machine output; distinguish user error vs compiler defects. Compile-fail tests, property tests, fuzzing, differential tests, actual OS and DB integration/performance/security regression suites. Watch/incremental/parallel builds, LSP, bounded dependency caches, reproducible locked/offline build profiles, typed generated documentation and security inspection. Keep dependency count modular/selective.

## Hygiene

Automatic safe deterministic cleanup in local modes only, no source deletion of public logic or intentional unused declarations without approval. `xeo tidy --check` and `--dry-run` not mutating. Remove unused imports/provably unnecessary dependencies only after analyzing tests, platform targets/conditional compilation, generated files and declared profiles, and lock graph. Detect redundant/unreachable code and unused authority; distinguish source removal from link-time production elimination. `build --locked` and `--frozen` disallow graph mutation/download as specified. Formatter semantics preservation tested.

## Package manager threat model

Lockfile deterministic exact resolution, source/registry pinning, cryptographic content integrity, signed releases with validated trust roots and revocation/rotation policy, immutable versioning, provenance, offline cache verification, dependency confusion and namespace ownership controls, private registries and license reporting/SBOM. No arbitrary unrestricted install scripts. Package required capabilities as typed metadata; direct/transitive capability changes require explicit approved manifest changes, not installed dependencies assigning their own privileges. Audit vulnerabilities against pinned advisories with timestamp/version, report unknown/offline coverage. Registry publish requires explicit user authorization and signed release, no implicit publication from local builds.

## Artifact contract (target)

```
build/
├── application
├── application.security.json
├── application.verification.json
├── application.sbom.json
├── application.provenance.json
├── application.schema.sql       # only if DB models present
├── application.schema.json
├── application.database.json
└── migrations/
```

Security artifact lists actual supported authorities: ports/protocols/destinations, filesystem, environment, process, package effects, resource limits, runtime policy and platform TCB, limitations. Verification artifact lists exact proven vs checked vs assumed vs unsupported obligations/coverage, solver versions and independent certificate where supported. Embedded executable policy and artifact digests cryptographically bind exact executable identity; editable sidecar is explanatory, never authority source. A self-consistent hash isn't signature or independent authenticity proof; sign/release provenance needs separately trusted identity. Build reports must not mark unsupported checks "PASS"; no fake solver result. SBOM includes actual dependencies/toolchain/runtime and license where known. No embedded secret in source/metadata/binary, no overclaim without scan tests. Reproducibility test independently rebuild and compare bytes with pinned tools/settings; record platform and linker limitations. Deployment for Linux x86-64/ARM64 first, then macOS, Windows, wasm32; target-specific enforcement checked separately. Lambda/edge/container diagnostics distinguish platform host policy and unsupported scoped capabilities. No binary uses separate installed language runtime on supported target.

## Performance methodology

Hello World stripped Linux target 5–50 KB; CLI 50–500 KB; HTTP API 200 KB–1 MB; HTTPS+JSON 500 KB–3 MB are aspirations, not promises. Whole-program DCE/LTO/function linking, specialization, symbol strip, escape/stack allocation, constant folding/inlining, PGO and optional static linking evaluated with correctness preserved. Always report actual on-disk binary size/type/link dependencies and platform, not just code section. Benchmark comparable Rust, Go, Zig, C, similar native tools: compile/incremental time, size, cold startup, latency, memory CPU, allocations, throughput, exceptions, sandbox overhead and security profile. Publish sample sizes and hardware, commands, input, versions, repeat collection; no disabling baseline security to improve speed. Release stability, self-hosting, bootstrap reproducibility/diverse compilation and independent verification are future goals.

The [0.14 manifest](capability-manifest.md) is a strict immediate-parent TOML subset. Canonical effective policy may be embedded in ELF; policy and raw input hashes are recorded in sidecars.

**0.15 implementation update:** The earlier console-only profile remains available. [One-shot IPv4 loopback listener](loopback-listener.md) adds a separate restricted source entry with one exact approved manifest port, checked literal payload, trusted startup descriptor isolation and exact kernel filter. No general networking, HTTP or public service; prior console-only limitations describe historical milestones. TCP port approval alone does not bind or change firewall rules.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.

**0.20 implementation update:** [Exhaustive finite typed-IR postconditions](finite-postconditions.md) introduces one explicit ensures on restricted pure functions with up to two finite Bool/Int8/UInt8 parameters. Actual total correctness under modeled checked IR, complete finite enumeration and counterexamples; no requires, SMT, proof certificate or machine-code proof. Prior no-proof milestones remain historical.

**0.21 implementation update:** [Total finite preconditions and native guard](finite-preconditions.md) adds optional requires checked for every finite input, nonempty admitted domain, conditional postcondition and actual mandatory native entry guard exit78. Prior no-requires model remains unchanged. No static caller proof, SMT, machine-code proof or database contract claim.

**0.22 implementation update:** [Offline PostgreSQL schema generation](postgresql-schema.md) implements strict scalar/nominal model, explicit constraints and deterministic reviewable DDL/schema/report. Actual PostgreSQL 17.12 tests validate stored-value constraints; no Xeo runtime query, typed binding, connectivity, transaction ownership, automatic migrations or tenant RLS yet.

**0.23 implementation update:** [Offline compiler-typed PostgreSQL reads](postgresql-queries.md) adds a closed static SELECT query declaration, exact logical column/parameter types, immutable emitted quoted SQL with bound slots and typed result/transaction requirement metadata. Actual external PostgreSQL/libpq test proves generated artifacts and separate value binding, not a shipped Xeo connector, runtime transaction, TLS or tenant/security guarantee.

**0.24 status:** [Experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md) supports the bounded verified TLS/SCRAM read subset through Rust and libpq. Offline schema/query artifact semantics are unchanged; no Xeo application-source DB capability, mutations, pooling or tenant isolation yet.

**0.25 status:** [Brokered native PostgreSQL integer assertion](postgresql-native-assertion.md) is a closed app-entry profile executed through an optional trusted host broker. It compiles actual native code, has a dedicated manifest, private IPC and no credentials/network/raw SQL in the child. General Xeo language query results, writes, transaction scopes, pooling, tenant isolation and standalone DB deployment remain unsupported.

**0.26 status:** [Native typed Optional result handler](postgresql-native-handler.md) passes the actual committed scalar or absence to an ordinary checked native Xeo function behind the existing broker; no host evaluator or new application authority. No general DB query expressions, writes, owned transaction scopes, pooling or tenant isolation yet.

**0.27 status:** [Compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md) supports exact approved two-INSERT transactions with tested rollback/uncertain outcomes. Native Xeo application write dispatch and general transaction capability remain unsupported. Existing read-only profiles unchanged.

**0.28 status:** [Explicit native source atomic transaction](postgresql-native-transaction.md) connects the closed two-INSERT scope to a separately approved writer broker, preserving actual DB outcome even if native receipt fails. Existing read apps remain separate; general owned transaction handles, dynamic operations, typed catches, pooling and tenant isolation not yet supported.

**0.29 status:** [Typed native rollback-before-catch](postgresql-rollback-handler.md) is a closed transaction catch bridge. A pure ordinary native typed handler receives confirmed rolled-back stage and reason only; no user retry or write, unknown/unconfirmed outcomes bypass. General catches inside a transaction and rollback-only language handles remain planned.

**0.30 status:** [Owned rollback-only trusted-host write transaction](postgresql-owned-transaction.md) is a separate move-only Rust handle that irreversibly rolls back and discards on any failed operation; caught errors cannot allow a later commit. The prior native source profile is fixed-scope, not yet a general ownership-managed source transaction or in-scope catch interface.
