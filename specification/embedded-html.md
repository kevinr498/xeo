# Phase 0.17 — one compile-time embedded HTML asset

Implemented and tested in Xeo 0.17.0. Extends [0.16 bounded HTTP](http-loopback.md) with actual embedded HTML content. Experimental fixed one-shot Linux x86-64 native executable. One explicitly named physical sibling HTML file embedded as immutable compile-time snapshot and served at root GET. No arbitrary runtime filesystem privileges, full frontend integration, multi-asset router, caching, public HTTP or production security claim.

## Explicit entry and scope

```toml
[security]
default = "deny"
[network.inbound]
tcp = [18082]
```
```xeo
import std.web
fn main() {
    web.serveAsset(18082, "index.html")
}
```

Put index.html, source and xeo.toml together in the same physical source directory. Exact std.web import, sole unconditional serveAsset(port,literal_basename) in one no-arg Unit main, approved static port match, no extra declarations/code or mixed console/raw network. Basename grammar [A-Za-z0-9_-]+.html, exact lowercase extension, max64 ASCII bytes, nonempty stem. No absolute path, separators, dot/traversal, Unicode, percent encoding, URL or dynamic lookup. One file, no directories. GET / returns snapshot regardless basename, /index.html unsupported. Prior web.serve and net.serve profiles preserved. Absent grant rejects, unused grant no bind. No frontend build command, network request or discovery.

## Trusted compile-time snapshot

Exact profile, port and basename validated before explicit FnOnce trusted loader. Library check_with_asset_loader / assembly_with_asset_loader accept trusted host-supplied UTF-8 String snapshot; older API without loader refuses asset. CLI check/build/run/xeoc supply same loader. Validated basename joins canonical physical immediate source parent (0.14 discovery). Regular non-symlink nlink=1 required; read-only O_NOFOLLOW|O_NONBLOCK open, verify regular single-link inode/device against pre-open metadata. Read at most16385 bytes, reject empty/>16384/invalid UTF-8/missing/unreadable/FIFO/directory/symlink/hardlink. Trusted stable build filesystem assumption, not full hostile-concurrent rename/in-place mutation proof. Forbid direct executable/sidecar output clobber. Build staging/atomic rename retained; failed run does not execute stale artifact.

Snapshot bytes not parsed, sanitized, minified, transformed or automatically linked. HTML, inline styles/scripts and valid UTF-8 exact bytes served; use trusted HTML only. Browser script/network activity independent of native server permissions, no CSP/security sanitization claim. Asset may later change/disappear, binary serves exact earlier snapshot; rebuild to update. Same snapshots/policy reproduce same executable; changed asset changes ELF/body digest but not capability hash.

## Native response

Same trusted startup, exact locally approved port and strict 0.16 GET / parser, four header allowlist, exact local Host, no CL/TE/body/duplicates/trailing observed bytes, request ceiling4096, up to16 polls/recv512 per 500ms, initial5s readiness. No proof delayed bytes after terminator inspected. Malformed/unsupported no response76, poll/accept75, startup125. Fixed precomputed response HTTP/1.1 200 OK, Content-Type: text/html; charset=utf-8, Content-Length exact asset bytes, Connection: close, CRLFCRLF, exact snapshot. No chunked transfer encoding. Max32 nonblocking poll/send attempts, each copies min(remaining,2048) from read-only response into fixed scratch; send MSG_NOSIGNAL, checked actual positive count<=offered chunk, advance/decrease only by count. EAGAIN/EINTR retry within cap; poll/send failure or cap exit74, possible partial output. Complete accepted kernel response exits0, not peer delivery guarantee. Literal text still uses16 attempts, old outputs unchanged. HTTP BPF allowlist unchanged: exact poll pointer/count/two timeouts, accept4 fd3 null args flags, recvfrom fd4 512 fixed pointer, sendto fd4 fixed scratch len1..2048 flags/null dest, exit, upper/lower checks and x32 denial. Fixed code controls content/sequence/attempt counts, BPF doesn't inspect pointed memory/history. No runtime filesystem, arbitrary MIME, range, compression, ETag, multi-path/public/TLS. No hard wall-clock scheduling guarantee.

## Content identity and evidence

Asset profile appends exact canonical `network.inbound.protocol=http-asset-one-shot-v1` plus newline; prior raw and literal HTTP hashes preserved. Capability identity describes port/profile not content. CLI computes SHA256 over exact IR payload bytes, embeds marker XEO_EMBEDDED_ASSET_V1 NUL basename NUL decimal length NUL lowercase SHA256 NUL and body in read-only native response; verifies linked artifact contains marker/body before publication. Provenance embedded_asset name/sha256/bytes/MIME, executable/source/raw/effective policy hashes, no absolute asset path or raw content in sidecar. Security profile loopback-http-asset-one-shot, actual restricted syscalls. Verification actual literal, regular snapshot, evidence and runtime checks, not formal proof. No signature/runtime self-integrity; editable files/reports cannot expand or alter compiled policy.

SEC-006 shape/port/basename/length, ASSET-001 missing loader/invalid/unreadable asset, BUILD-001 clobber, BUILD-004 absent evidence. See [native evidence](../validation/milestone-0.17.md). Full frontend, routes, public server, production guarantees remain planned.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.
