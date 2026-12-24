# Xeo language specification — draft 0.80

**Secure by design. Correct by construction.**

Status: design draft for an independently implemented, statically typed language. This document set is normative for intended semantics only where explicitly labeled **target**; it is neither a proof of correctness nor a list of shipped functionality. The bootstrap implementation has an intentionally smaller accepted grammar and a narrower target, documented in [bootstrap.md](bootstrap.md) for 0.1 and [numeric-nominal.md](numeric-nominal.md) for 0.2 and [structs.md](structs.md) for 0.3 and [enums-match.md](enums-match.md) for 0.4 and [optional-result.md](optional-result.md) for 0.5 and [generic-functions.md](generic-functions.md) for 0.6 and [generic-aggregates.md](generic-aggregates.md) for 0.7 and [stack-borrows.md](stack-borrows.md) for 0.8 and [affine-values.md](affine-values.md) for 0.9 and [native-arena.md](native-arena.md) for 0.10 and [typed-exceptions.md](typed-exceptions.md) for 0.11 and [finally.md](finally.md) for 0.12 and [exceptional-cleanup.md](exceptional-cleanup.md) for 0.13 and [capability-manifest.md](capability-manifest.md) for 0.14 and [loopback-listener.md](loopback-listener.md) for 0.15 and [http-loopback.md](http-loopback.md) for 0.16 and [embedded-html.md](embedded-html.md) for 0.17 and [sequential-html.md](sequential-html.md) for 0.18 and [embedded-site.md](embedded-site.md) for 0.19 and [finite-postconditions.md](finite-postconditions.md) for 0.20 and [finite-preconditions.md](finite-preconditions.md) for 0.21 and [postgresql-schema.md](postgresql-schema.md) for 0.22 and [postgresql-queries.md](postgresql-queries.md) for 0.23 and [postgresql-runtime.md](postgresql-runtime.md) for the separate host-side 0.24 runtime and [postgresql-native-assertion.md](postgresql-native-assertion.md) for 0.25 and [postgresql-native-handler.md](postgresql-native-handler.md) for 0.26 and [postgresql-write-pair.md](postgresql-write-pair.md) for 0.27 and [postgresql-native-transaction.md](postgresql-native-transaction.md) for 0.28 and [postgresql-rollback-handler.md](postgresql-rollback-handler.md) for 0.29 and [postgresql-owned-transaction.md](postgresql-owned-transaction.md) for 0.30. See [feature status and delivery gates](roadmap.md). Reject unsupported syntax; never silently reinterpret it.

Language: Xeo; source: `.xeo`; compiler: `xeoc`; developer CLI: `xeo`; project declaration: `xeo.toml`; locked package graph: `xeo.lock`. Compiler initially written in Rust, independently parses Xeo, checks its own types and emits a typed IR and native machine instructions. Assembly used as a machine-code backend is not source-to-source translation into another general-purpose language. Proposed licence: Apache-2.0. Eventual self-hosting is a separate milestone.

## Documents

- [Security charter and independent adversarial acceptance gates (target)](security-charter.md)
- [Implemented 0.78 bounded scalar owned vectors](owned-heap-vector.md)
- [Implemented 0.79 scoped x86 executable hardening](x86-executable-hardening.md)
- [Implemented 0.80 checked inherited decimal input](checked-stdin.md)

- [Implemented 0.1 bootstrap baseline](bootstrap.md)
- [Implemented 0.2 checked integer widths and distinct nominal types](numeric-nominal.md)
- [Implemented 0.3 finite typed value structures](structs.md)
- [Implemented 0.4 algebraic enums and exhaustive match statements](enums-match.md)
- [Implemented 0.5 built-in Optional and Result values](optional-result.md)
- [Implemented 0.6 explicit user-defined generic functions](generic-functions.md)
- [Implemented 0.7 finite user-defined generic aggregates](generic-aggregates.md)
- [Implemented 0.8 call-scoped stack borrowing](stack-borrows.md)
- [Implemented 0.9 affine scalar ownership](affine-values.md)
- [Implemented 0.10 native scalar arena](native-arena.md)
- [Implemented 0.11 native typed recoverable exceptions](typed-exceptions.md)
- [Implemented 0.12 native finally](finally.md)
- [Implemented 0.13 bounded exceptional arena cleanup](exceptional-cleanup.md)
- [Implemented 0.14 strict console capability manifest](capability-manifest.md)
- [Implemented 0.15 exact one-shot IPv4 loopback listener](loopback-listener.md)
- [Implemented 0.16 bounded loopback HTTP root response](http-loopback.md)
- [Implemented 0.17 compile-time embedded HTML](embedded-html.md)
- [Implemented 0.18 bounded sequential HTML connections](sequential-html.md)
- [Implemented 0.19 fixed three-asset embedded site](embedded-site.md)
- [Implemented 0.20 exhaustive finite typed-IR postconditions](finite-postconditions.md)
- [Implemented 0.21 total preconditions and guarded conditional proofs](finite-preconditions.md)
- [Implemented 0.22 offline PostgreSQL model/schema generation](postgresql-schema.md)
- [Implemented 0.23 offline compiler-typed PostgreSQL reads](postgresql-queries.md)
- [Implemented 0.24 experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md)
- [Implemented 0.25 experimental brokered native PostgreSQL integer assertion](postgresql-native-assertion.md)
- [Implemented 0.26 real native typed Optional database handler](postgresql-native-handler.md)
- [Implemented 0.27 compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md)
- [Implemented 0.28 explicit native atomic write transaction](postgresql-native-transaction.md)
- [Implemented 0.29 typed native rollback-before-catch](postgresql-rollback-handler.md)
- [Implemented 0.30 owned rollback-only trusted-host transaction](postgresql-owned-transaction.md)
- [Implemented 0.31 staged native inner transaction catch](postgresql-staged-transaction.md)
- [Implemented 0.32 owned serializable typed lookup and insert](postgresql-mixed-transaction.md)
- [Implemented 0.33 native typed read-to-write dataflow](postgresql-native-mixed.md)
- [Implemented 0.34 generalized ordered trusted-host transaction plan](postgresql-transaction-plan.md)
- [Implemented 0.35 generalized native ordered transaction plan](postgresql-native-ordered-plan.md)
- [Implemented 0.36 tenant-aware role-bound PostgreSQL schema](postgresql-tenant-schema.md)
- [Implemented 0.37 tenant-approved runtime and actual catalog guard](postgresql-tenant-runtime.md)
- [Implemented 0.38 native tenant-authorized transaction plan](postgresql-native-tenant-plan.md)
- [Implemented 0.39 bounded synchronous reusable tenant pool](postgresql-tenant-pool.md)
- [Implemented 0.40 offline safe migration planning](postgresql-migration-plan.md)
- [Implemented 0.41 explicit ordinary live migration/status](postgresql-migration-runtime.md)
- [Implemented 0.42 ordinary PostgreSQL application role authority](postgresql-application-role.md)
- [Implemented 0.43 tenant-aware reviewed migration](postgresql-tenant-migration.md)
- [Implemented 0.44 compiler-sealed transactional outbox enqueue](postgresql-outbox.md)
- [Implemented 0.45 separate outbox typed claim/acknowledgement](postgresql-outbox-delivery.md)
- [Implemented 0.46 native sealed transactional outbox](postgresql-native-outbox.md)
- [Implemented 0.47 sealed typed PostgreSQL UPDATE](postgresql-update.md)
- [Implemented 0.48 native typed UPDATE plan](postgresql-native-update.md)
- [Implemented 0.49 sealed optimistic version UPDATE](postgresql-version.md)
- [Implemented 0.50 native optimistic CAS](postgresql-native-version.md)
- [Implemented 0.51 symbolic checked affine integer contracts](affine-contracts.md)
- [Grammar and syntax](grammar.md)
- [Operational and compilation semantics](semantics.md)
- [Types and validation](types.md)
- [Ownership and memory safety](ownership.md)
- [Exceptions and effects](exceptions.md)
- [Capability algebra and manifests](capabilities.md)
- [Threat model, TCB and enforcement](security.md)
- [Concurrency](concurrency.md)
- [Formal verification](verification.md)
- [Native web and browser applications](web.md)
- [Native PostgreSQL and ORM](database.md)
- [Mandatory database integrity and executable SQL boundary (target)](database-integrity.md)
- [CLI, package management and build artifacts](toolchain.md)
- [Roadmap and feature gates](roadmap.md)

## Reading the specifications

**MUST** and **MUST NOT** are acceptance requirements for a feature's eventual implementation. **SHOULD** identifies a default subject to documented trade-offs. Aspirational performance objectives are not guaranteed. Syntax marked "proposed" requires a grammar revision and tests before release. No production security guarantee may be inferred from a document or successful happy-path demo. Platform and feature restrictions are part of the language contract, not optional warnings.

## Design constraints

1. One statically known type per expression; no universal dynamic escape hatch, implicit unsafe casts, unchecked pointers, null references or uninitialized values.
2. Explicit, non-escalating authority; compile-time effects plus runtime/OS controls, fail closed if required enforcement cannot be established.
3. Ownership, deterministic cleanup, checked arithmetic, typed exceptions and proof obligations are language properties, not opt-in framework conventions.
4. Native, modular standard library, no separately installed general-purpose runtime for supported native binaries; existing audited protocol and crypto implementations are legitimate implementation components.
5. Truthful diagnostics, independent validation, reproducible artifact manifests, no unvalidated throughput or safety guarantees.

- [Implemented 0.52 native verified database calculation plans](postgresql-native-verified.md)

- [Implemented 0.53 two-input native verified calculation plans](postgresql-native-verified-pair.md)

- [Implemented 0.54 native verified version CAS](postgresql-native-verified-version.md)

- [Implemented 0.55 strict native verified row provenance](postgresql-native-verified-row.md)

- [Implemented 0.56 bounded two-row verified conservation](postgresql-native-verified-conservation.md)

- [Implemented 0.57 runtime-checked native conservation](postgresql-native-verified-conservation-checked.md)

- [Implemented 0.58 native typed external input bindings](postgresql-native-input.md)

- [Implemented 0.59 native computed external input](postgresql-native-input-computed.md)

- [Implemented 0.60 native verified external input](postgresql-native-input-verified.md)

- [Implemented 0.61 verified paired external inputs](postgresql-native-input-verified-pair.md)

- [Implemented 0.62 relational affine integer contracts](relational-affine-contracts.md)

- [Implemented 0.63 relational verified external input](postgresql-native-input-relational.md)

- [Implemented 0.64 dynamic checked native relational row debit](postgresql-native-input-relational-row.md)

- [Implemented 0.65 exact upper-sum relational contracts](sum-relational-affine-contracts.md)

- [Implemented 0.66 dynamic verified two-row transfer](postgresql-input-relational-transfer.md)

- [Implemented 0.67 native ordered read-only plans](postgresql-input-read-plan.md)

- [Implemented 0.68 native Optional read-only results](postgresql-input-optional-read-plan.md)

- [Implemented 0.69 native required record projections](postgresql-input-record-read-plan.md)

- [Implemented 0.70 nullable native record fields](postgresql-input-nullable-record-read-plan.md)

- [Implemented 0.71 native fixed-length typed arrays](fixed-arrays.md)

- [Implemented 0.72 bounded native owned heap](owned-heap.md)

- [Implemented 0.73 bounded inferred local loans](inferred-local-loans.md)

- [Implemented 0.74 optional bounded managed graph tracing](managed-gc.md)

- [Implemented 0.75 optional typed managed graph payloads](typed-managed-gc.md)
