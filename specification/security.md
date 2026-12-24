# Threat model, trusted computing base and enforcement

## Security statement

**Security is enforced by the language, not entrusted to the developer.** The [security charter and acceptance gates](security-charter.md) establish cross-cutting normative targets and stable requirement IDs. This threat model and the versioned feature entries below describe scoped assumptions and actual evidence rather than claiming all targets are implemented.

Xeo's design is security-first, not yet security-certified. Its guarantee boundary must be documented per feature and platform. Source-level rejection of arbitrary system calls is necessary but not sufficient for native executable sandboxing. No production readiness implied by bootstrap binaries.

## Assets and adversaries

Protect tenant and application records, credentials and workload identity, local files, network boundaries, database grants, build provenance, native execution resources, frontend/server separation, and availability. Treat external network clients, users, compromised dependencies, malicious packages, forged inputs, untrusted data sources, system environmental choices, attacker-controlled manifest/config and shared resource state as threats within documented authority boundaries. Consider compromised app logic operating strictly within granted permissions: capability minimization alone cannot prove business-level authorization. Compiler bugs, optimizer unsoundness, runtime defects, third-party driver/TLS vulnerabilities and misconfigured OS policies remain credible. Host root, malicious kernel/hypervisor, hardware attacks, adversarial linker, and unvalidated side-channel defenses are outside the initial assurance claim, not impossible threats.

| Threat | Intended controls | Required evidence |
|---|---|---|
| Undeclared binding/socket/network destination | Compile-time scope + runtime broker/resolution policy + OS egress/FD restrictions | Negative port, protocol, IPv4-mapped IPv6, hostname redirect/rebind/inheritance tests |
| Filesystem traversal/symlink/escape | Directory FD rooted resolution, Landlock or platform sandbox, no ambient FD | Symlink and rename-race/parent FD regressions |
| Secret disclosure | Information-flow types; sink authorization; separate server-only builds; redact logs and errors | Compile-fail and runtime telemetry/crash inspection |
| Supply-chain privilege escalation | Signed immutable packages, locked hashes, no unrestricted install scripts, explicit dependency attenuation | Tampering, namespace spoofing, transitive effects tests |
| Memory/ownership violation | Type/loan analysis and checked operations; minimal audited runtime; validated lowering | Compile-fail, fuzz, UB regression, differential tests |
| Data races/excess concurrency | Ownership-aware transfer/synchronization, bounded structured lifetimes | Concurrent/cancel/timeout tests |
| SQL injection/tenant leakage | Bound typed parameters, restricted db role and validated authorization context, RLS, tenancy-aware joins | Actual PostgreSQL role/connection/policy negative tests |
| TLS downgrade/forgery | Required TLS, certificate+hostname verification, approved cryptography | Invalid CA/hostname/downgrade/revocation policy tests |
| HTTP smuggling/traversal/abuse | Audited parsing, limits, bounded queues, auth, anti-CSRF/CORS policy and target validation | Differential framing, path, slow-client and limits tests |
| Proof/manifest forgery | Content binding, independently checked proof where supported, refusal on unknown obligations | Modified executable/report, solver timeout/unknown tests |
| Resource exhaustion | Request/depth/size, CPU, memory, pool, task and file descriptor limits | Stress/fault/saturation/cleanup tests |

## Trusted computing base (TCB)

A build's TCB includes parser, resolver, type/ownership/effect/flow checkers, verifier and trusted proof checker, typed IR/optimization validation, machine backend and linker, compiler Rust toolchain and dependencies, package resolver/integrity verifier, native runtime sandbox and adapters, OS kernel/filesystem/network services, cryptographic implementations, platform identity/credential systems, and PostgreSQL host+roles+constraints for database claims. A third-party solver is part of TCB unless its proof certificate is checked independently. Trust boundaries include OS process start and privilege/pre-exec bootstrap, C/ABI intrinsics, broker protocols, native TLS/connect adapters. Compile reports disclose target, exact versions/hashes, and which components are actually present. Minimize TCB; remove unused runtime features through real linking while preserving checks. When initial backend uses GNU as/ld, those and generated machine assembly are in bootstrap trust chain; no claim of verified backend.

## OS enforcement strategy

Linux first. Use `no_new_privs` and seccomp filter with architecture validation; deny arbitrary syscalls and fail if filter initialization fails. A minimal pure/bootstrap executable may support only an explicitly permitted write to standard output and termination, with no dynamic resource authority: inherited stdout is necessarily a selected capability to an existing stream, not arbitrary FD writing. If stdout is redirected to file/pipe/socket by caller, caller has supplied that endpoint; report as such and do not claim no external data leak whatsoever. Restrict any writes by FD, creation/open/dup/exec/network denied. Close inherited FDs or ensure mediated operations cannot reach them. Validate architecture and detect x32/syscall number variants; test seccomp failure; if no enforceable profile available, do not start a build that claims it. A kernel sandbox is not a mathematically proven compiler.

General filesystem permissions later via Landlock/openat2-like safe resolution, privileges dropping, namespaces, restricted FD environment, and policy-compatible host integration. Seccomp filters syscall numbers and arguments but cannot reliably inspect pointed-to hostnames and mutable path buffers; use namespaces/firewall, broker and trusted FD passing with validated destination/path. Avoid TOCTOU. Resource ceilings via cgroups/rlimits as host support allows. Network namespace constraints plus host-managed policies for allowed egress, not merely wrapper calls. Linux ARM64 requires distinct ABI/test/support. macOS, Windows, wasm, container and serverless host integration require their own validated enforcement and documented limitations; fail closed when declared guarantee unsupported. Deployment may further narrow permissions but never widen compiled maximum.

## Verification and tests

Use compile-fail tests plus runtime negative harness; test denied direct paths through actual supported adapter and OS confinement without exposing arbitrary-syscall application syntax. Correlate machine code with executable policy, verify failure behavior, compare outputs under different grants. Negative coverage must not be replaced by mocked success. Benchmarks must retain security features. Publish threat assumptions, known unsupported protections and exact test results, and require independent security review before production.

The [0.14 manifest](capability-manifest.md) adds strict build-time association and immutable policy evidence. The trusted stable build tree and narrow native console sandbox remain limitations; broader network/filesystem directives are not accepted.

**0.15 implementation update:** The earlier console-only profile remains available. [One-shot IPv4 loopback listener](loopback-listener.md) adds a separate restricted source entry with one exact approved manifest port, checked literal payload, trusted startup descriptor isolation and exact kernel filter. No general networking, HTTP or public service; prior console-only limitations describe historical milestones. TCP port approval alone does not bind or change firewall rules.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.

**0.24 status:** [Experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md) supports the bounded verified TLS/SCRAM read subset through Rust and libpq. Offline schema/query artifact semantics are unchanged; no Xeo application-source DB capability, mutations, pooling or tenant isolation yet.

**0.25 status:** [Brokered native PostgreSQL integer assertion](postgresql-native-assertion.md) is a closed app-entry profile executed through an optional trusted host broker. It compiles actual native code, has a dedicated manifest, private IPC and no credentials/network/raw SQL in the child. General Xeo language query results, writes, transaction scopes, pooling, tenant isolation and standalone DB deployment remain unsupported.

**0.26 status:** [Native typed Optional result handler](postgresql-native-handler.md) passes the actual committed scalar or absence to an ordinary checked native Xeo function behind the existing broker; no host evaluator or new application authority. No general DB query expressions, writes, owned transaction scopes, pooling or tenant isolation yet.

**0.27 status:** [Compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md) supports exact approved two-INSERT transactions with tested rollback/uncertain outcomes. Native Xeo application write dispatch and general transaction capability remain unsupported. Existing read-only profiles unchanged.

**0.28 status:** [Explicit native source atomic transaction](postgresql-native-transaction.md) connects the closed two-INSERT scope to a separately approved writer broker, preserving actual DB outcome even if native receipt fails. Existing read apps remain separate; general owned transaction handles, dynamic operations, typed catches, pooling and tenant isolation not yet supported.

**0.29 status:** [Typed native rollback-before-catch](postgresql-rollback-handler.md) is a closed transaction catch bridge. A pure ordinary native typed handler receives confirmed rolled-back stage and reason only; no user retry or write, unknown/unconfirmed outcomes bypass. General catches inside a transaction and rollback-only language handles remain planned.

**0.30 status:** [Owned rollback-only trusted-host write transaction](postgresql-owned-transaction.md) is a separate move-only Rust handle that irreversibly rolls back and discards on any failed operation; caught errors cannot allow a later commit. The prior native source profile is fixed-scope, not yet a general ownership-managed source transaction or in-scope catch interface.

**0.79 x86 security update:** [effective native executable hardening](x86-executable-hardening.md) applies a fail-closed personality query to all existing compiler-generated x86 console, listener and DB child emitters. Restricted generated ELF range/layout and immutable evidence checks and actual kernel NX/denial validation expand the bounded XE-BIN-01/CAP-01 scope. This does not certify the host broker or claim general exploit mitigations/production readiness.

**0.80 input update:** [checked decimal stdin](checked-stdin.md) admits only a sealed single-use Untrusted<DecimalLine> source token, a named native bounded validator returning typed Result, explicit grant and exact fd0 byte-read seccomp guard. It establishes a narrow actual XE-IN-01/02 boundary, not general taint tracking, arbitrary file input or a formal information-flow proof.

**0.81 secret update:** [sealed fixed-width secret equality](secret-equality.md) adds one explicit comparison within a dedicated capability profile. Secret markers cannot be forged or escape into ordinary code; startup verifies nondumpability before reading either inherited regular file descriptor and seccomp restricts each to its own bounded byte reader. Valid comparisons examine all 32 bytes; only the equality bit or generic InvalidInput is exposed. Private bounded storage is cleared before returning. This is not a general information-flow proof, password authenticator, universal secure erase, or end-to-end timing guarantee.

**0.82 context output update:** [native bounded HTML text escaping](html-text.md) limits the isolated source token to one dedicated text-context sink. Exact printable ASCII validation is complete before any output, with bounded expansion and exact kernel byte buffers. This is not a general sanitizer or assertion of universal XSS prevention.

**0.83 localhost web update:** [native bounded HTTP text query](http-text-query.md) accepts only one exact GET path and field through the existing bounded HTTP parser, decodes once, validates completely before generating a fixed context-safe escaped text response, and checks actual native output lengths. No raw application query strings, general request routing, TLS or general XSS guarantee.

**0.84 native handler update:** [bounded numeric HTTP handler](http-uint-query.md) validates the entire supported request and canonical UInt64 query before invoking a real closed, ordinary compiler-checked handler. Arithmetic traps occur before any output; only a bounded canonical JSON number is serialized. No arbitrary web effects or general API guarantees.

**0.85 bounded call graph update:** [native typed HTTP helper graph](http-uint-query-graph.md) requires a distinct explicit capability format, exact ordinary checked scalar call signatures, reachable acyclic syntactic call closure and bounded frame/depth/work accounting. Untrusted observed request validation and exact kernel restrictions remain unchanged; no general native proof or arbitrary effects.

**0.86 typed body update:** [native bounded typed JSON POST](http-uint-json-post.md) adds distinct exact request-body authority. Mandatory unique headers and complete declared canonical body are validated before ordinary checked native handler execution. The receive budget cannot reset at the header/body boundary; invalid requests and arithmetic traps emit no response. Scoped observed-byte bounds, not a universal HTTP/smuggling/JSON security proof.
