# Capability algebra and manifests

## Semantics

Authority is deny-by-default. Capabilities are unforgeable runtime objects with static phantom/domain/scope type and controlled constructors in a trusted boundary. A capability denotes a set of authorized operations on resources with conditions (identity, destination, temporal constraints, limits). Ordering (a preceq b) denotes every operation in a also in b. Attenuation is meet/intersection ((a \wedge b)); no ambient union operation is available to ordinary application code. Explicitly authorized delegation supplies a subset to a function/package/task. Effects cannot exceed capabilities in scope:

```
Γ ; Δ ; A ⊢ call f(args) : τ ! ε
if ε.capabilities ⊆ A and each arg is type/ownership valid.
A_runtime = A_compiled ∩ A_deployment ∩ A_host
```

Compile-time declaration establishes upper bound, not runtime acquisition or firewall change. An imported package does not receive application's authorities transitively; every callable interface must declare/expose effects and all capability handoffs are deliberate. A library may not forge broader authority through deserialization, dynamic loading, callbacks or unsafe FFI. Untrusted components may require stronger process/Wasm sandboxing than language restrictions.

## Manifest model

```toml
[package]
name = "billing-api"
version = "1.0.0"
[security]
default = "deny"
[network.inbound]
tcp = [8080]
udp = []
[network.outbound]
"api.stripe.com" = [443]
"database.internal" = [5432]
[filesystem]
read = ["/app/config"]
write = ["/tmp/billing"]
[environment]
allow = ["DATABASE_URL"]
[process]
spawn = false
```

Compile-time constant destinations checked against allowed scope; dynamic destinations checked immediately before OS operation, after normalization/resolution and redirects. Distinguish inbound listeners vs outbound connections vs outbound ephemeral source ports. Protocol TCP vs UDP, interface/address, CIDR, IPv4/IPv6, DNS, explicit ephemeral inbound ports, sockets inherited from parent, raw sockets, Unix domain sockets and network namespace are separately scoped. DNS rebind defenses pin connection to a suitably authorized resolved address, validate TLS hostname and recheck each new resolution/redirect. Avoid treating DNS result or URL validation as sufficient authorization by itself. Prevent mapped v6 or alternate textual name/ID bypasses.

Filesystem path resolution must defend against symlink traversal, rename races and traversal; use directory-based constrained open mechanisms and/or OS policy with bounded roots. No implicit filesystem read from embedded frontend serving. File descriptors are authority; inherited FDs must be closed or validated against explicit grants, including standard I/O. Bootstrap defines only a narrow stdout effect granted by explicit source import std.io (not ambient access), distinct from general filesystem/network access; it is not permission to reopen arbitrary file descriptors or call arbitrary syscalls. Environment, subprocess, IPC, devices, secret stores, native loading, shared memory, and privilege changes are separately denied. Credentials are not capabilities; capability and credential both needed to exercise protected services.

All builds including dev/testing preserve baseline security. Permit tighter execution profiles; no ordinary unrestricted grant-all. Artifact manifest edits cannot widen baked authorities. A manifest usage diagnostics reports unused capabilities, proposed changes with review, and transitive package requirements; unused code elimination does not automatically expand or shrink granted authorities without clear reporting.


The [0.14 console manifest](capability-manifest.md) is the implemented strict immediate-parent stdout-only policy ceiling. Other target sections remain unsupported.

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
