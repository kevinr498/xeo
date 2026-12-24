# Phase 0.14 — strict single-file capability manifests

Implemented and tested in Xeo 0.14.0, experimental Linux x86-64 console-native compiler. First implemented xeo.toml policy boundary. Authorizes **only stdout** beyond unavoidable exit. Network, DNS, filesystem, environment, processes, package/dependency capability sections are rejected, not ignored. No manifest retains explicitly imported stdout bootstrap; not unrestricted mode.

## Supported syntax
```toml
[security]
default = "deny"
[console]
stdout = true
```
[security] and exactly default = "deny" required. Optional [console] may be omitted or empty; stdout defaults false; literal true or false only. Header order may differ. Strict bounded ASCII textual TOML subset (not full TOML): 16 KiB max, valid UTF-8 ASCII graphic characters, space/tab/newline/CR (CRLF accepted). Blank lines and # line/trailing comments; spaces/tabs trimmed around exact header/key/equals/value. Bare exact table/key spellings and literal double-quoted "deny" only; reject escapes, dotted keys, arrays, arbitrary strings, inline tables, numbers, unknown/out-of-table/duplicate entries, permissive default and unsupported capabilities. No dynamic reload or allow-all switch.

## Source and manifest association
Single-file source only; immediate physical regular .xeo source parent. CLI forms absolute source path from cwd, inspects normal components with symlink metadata (reject symlink), canonicalizes physical path, requires regular file. Each physical ancestor checked: manifest farther above immediate parent rejected even if immediate manifest exists (no silent inheritance/override). Only genuinely NotFound allows absence; metadata/read failure, nonregular file, directory, dangling/real symlink at policy name fail closed. Linux O_NOFOLLOW/O_NONBLOCK read-only opens source/manifest to avoid swapped final symlink/FIFO, compares device/inode/regular-file metadata against pre-open observation. Bounded exact read snapshots (manifest 16 KiB, source 256 KiB), UTF-8, hash consumed bytes. Trusted compiler/build tools/stable build filesystem assumed; this isn't a fully atomic hostile-concurrent-filesystem proof and does not eliminate all concurrent ancestor or in-place changes. Build-host access is not runtime authority. Ordinary relative paths supported; no multi-file/project-root inheritance.

xeo check/build/run and xeoc use same association/authorization; failed compile does not run stale binary. Source/policy output paths protected from direct clobber. Stage build and validate, reports published then executable last; digest identifies mismatched partial artifacts. Trusted compiler library check_with_manifest/assembly_with_manifest enforce supplied parsed ceiling, not path discovery or ELF/report embedding; CLI performs those. Legacy APIs without manifest retain explicit-import subset.

## Static authorization and effective kernel policy
Manifest approval is a ceiling. Import std.io requires console.stdout=true when manifest exists (otherwise SEC-005, even unused). io.println also requires explicit import; approval alone does not grant native write. No manifest retains explicit import authority. Source without import gets exit-only native seccomp; source with authorized import gets exit and write only to inherited FD1. Linux x86-64 startup no_new_privs + BPF architecture/argument allowlist, fail-closed startup 125, unauthorized syscall SIGSYS. Inherited fd1 may be terminal/file/pipe/socket; only writing existing descriptor is authorized, not opening others or constraining its destination. No broad network/FS/host isolation.

## Effective policy fingerprint and reports
Manifest CLI canonical ASCII encoding ending newline:
```
xeo-capability-v1
mode=manifest
security.default=deny
console.stdout.approved=true
console.stdout.effective=true
```
Booleans reflect parsed approval and statically checked effective import. Raw manifest SHA256 and canonical semantic SHA256 distinct. Marker XEO_CAPABILITY_POLICY_V1 + NUL, canonical content + NUL, lowercase hex digest + NUL appended to loaded read-only .rodata; build checks evidence in ELF. Actual kernel filter derived from checked IR, not read from evidence. Semantically equivalent formatting gives same canonical fingerprint/ELF, different raw manifest source digest; changing approval/effective import changes canonical fingerprint. Legacy ELF remains unchanged, no manifest fingerprint. Trusted sha256sum/as/ld; no new generated runtime required.

Security sidecar records executable SHA256, manifest mode (manifest/legacy_bootstrap), manifest_stdout_approved (null legacy), manifest_source_sha256 raw, effective_manifest_sha256 canonical, manifest_fingerprint_embedded, stdout_authorized and actual syscall allowlist. Provenance includes executable/manifest/source digests, compiler/backend version; verification lists check, not proof. Legacy hashes null. No raw path/secret contents. Unsigned digests identify build artifacts, not signed attestation/runtime self-integrity. Generated executable never reads xeo.toml or reports; editing/deleting them cannot expand kernel policy, manifest changes require rebuild. Executable tampering/trusted host compromise outside scope.

Diagnostics SEC-004 unsupported/malformed/oversized manifest or unsafe association/read; SEC-005 import denied; prior SEC/CLI/BUILD diagnostics remain.

## Evidence
76 Rust tests (4 new, 4 positive/36 rejected parser cases; actual seccomp matrix and kernel denials, read-only PT_LOAD evidence, reproducibility and fail-closed discovery/commands). Independent 523/523 CLI checks (42 new), consent, canonical hash, report tamper, stale-run, unsupported/unknown/duplicate/type/symlink/ancestor/FIFO/directory/oversize/UTF8 and output clobber. Nested example examples/manifest_console/hello.xeo 8,864-byte static ELF SHA a3efbe58ee1a379e4165c8fdef1ce7548c150486d1e9da68e09f2eab339958de, raw manifest SHA a285a5a27eced3c4880d1ccde6b1bed6ea739d52b0d7bde1a6d2b0b0666e6bb0, canonical SHA bb3e93f05bb4b1e62e7ca089da027cc7da4b7a250408d3768918029d2dac58a5. Prints Manifest-authorized console; legacy hello unchanged. No formal security proof or production assurance.

**0.15 implementation update:** The earlier console-only profile remains available. [One-shot IPv4 loopback listener](loopback-listener.md) adds a separate restricted source entry with one exact approved manifest port, checked literal payload, trusted startup descriptor isolation and exact kernel filter. No general networking, HTTP or public service; prior console-only limitations describe historical milestones. TCP port approval alone does not bind or change firewall rules.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.
