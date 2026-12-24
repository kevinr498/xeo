# Phase 0.15 — one-shot native IPv4 loopback listener

Implemented and tested in Xeo 0.15.0. First actual inbound TCP capability integrated with the [0.14 manifest](capability-manifest.md), restricted experimental Linux x86-64 executable. One statically authorized loopback port and one accepted nonblocking connection sending one immutable literal payload. Not a generic socket API, HTTP server, outbound connector, public service, TLS or production security guarantee.

## Explicit approval and source entry

```toml
[security]
default = "deny"
[network.inbound]
tcp = [39091]
```

Optional exact network.inbound table with required tcp key, exactly one canonical decimal integer 1–65535. No zero, leading zeros, signs, empty/multiple ports, ranges or strings. Space/tab allowed inside brackets; strict ASCII subset, required security deny, immediate regular source-parent manifest and no ancestor ambiguity. Duplicate/unknown keys rejected. No IPv6, UDP/raw sockets, outbound rules, wildcard/public address, dynamic ports or additional ports.

```xeo
import std.net
fn main() {
    net.serve(39091, "Hello from Xeo!")
}
```

Exact parsed std.net import and single no-argument Unit main with sole unconditional expression statement net.serve(port,literal_payload). A static integer literal must equal the approved port. Payload is one decoded String literal of 1–1024 UTF-8 bytes, sent verbatim without newline or framing. Other declarations, functions, generics, throws, conditionals, extra statements, stdout import, computed values or missing grant are rejected. Restricted listener IR and fixed native emitter are separate from ordinary program checks. Manifest grant alone does not bind/listen; unused grant retains ordinary console/exit-only profile. Build/check never binds. No firewall changes.

## Trusted startup

Linux native fixed _start sets no_new_privs, verifies fd0–2 open with fcntl(F_GETFD), closes inherited fd3+ with close_range(3,UINT_MAX,0) or fails closed. Creates AF_INET TCP SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC socket at exact fd3, binds fixed sockaddr_in (127.0.0.1, approved port network byte order), listens backlog1, installs mandatory architecture-checked seccomp before one-shot serving. All failed startup operations (including busy or unavailable port or unsupported kernel) exit125; no fallback wildcard/ephemeral port. Kernel implicit cleanup closes fds; standard descriptors are not used post-sandbox. No untrusted source application instructions run before provisioning. External proxies/forwarding/network namespace configuration may expose loopback indirectly and is outside the guarantee. TCP TIME_WAIT or another process may prevent immediate rebinding; no socket reuse fallback.

## Bounded post-startup operation and filter

1. Poll exact private static pollfd record (fd3/events POLLIN), one entry, 5000ms timeout. Require result1 and POLLIN, otherwise exit75.
2. accept4(3,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC); require exact fd4, otherwise exit75. No peer data or request is read.
3. sendto(4, exact compiled immutable payload pointer, exact byte length, MSG_NOSIGNAL,NULL,0) once. Full length returns exit0; partial/error exit74, possibly after partial delivery. No retries, atomic delivery guarantee or unlimited wait. Nonblocking I/O and bounded poll are not hard wall-clock scheduling guarantees.

Post-startup x86-64 syscall allowlist: exit (60); poll (7) exact pointer/count1/timeout5000; accept4 (288) fd3/null/null/flags0x80800; sendto (44) fd4/exact pointer/exact length/flags0x4000/null destination/addrlen0. Both halves of each specified 64-bit argument checked (high zero and exact low word on fixed low-address ELF). Arch and x32 checks, default KILL_PROCESS; denied syscall SIGSYS. No arbitrary socket/connect/bind/listen/open/read/write/close/dup/setsockopt. BPF cannot inspect pollfd contents; trusted fixed private record is updated by kernel revents only. Fixed generated sequence, not BPF history tracking, enforces one shot. Not a generic arbitrary native-code sandbox claim. No general rate limiting.

## Policy evidence

When a networking grant exists, canonical encoding appends:
```
network.inbound.tcp.approved=N
network.inbound.tcp.effective=N
network.inbound.bind=127.0.0.1
```
Effective is none if unused. Console approved/effective lines remain; listener effective stdout false. Embedded read-only canonical SHA256 evidence is bound to executable digest; raw manifest/source snapshot hashes separate. No grant preserves previous canonical and ELF. Report profile loopback-one-shot, approved port, effective port list, bind address, empty outbound, exact operations. Verification only claims actual listener-specific checks, not general ownership/SMT verification. Editing manifest/report after build does not change compiled policy.

## Evidence and limits

SEC-004 malformed/unsupported manifest; SEC-006 missing approval or unsupported source shape/port/literal. Runtime startup125, poll/accept75, send74, forbidden syscall SIGSYS. Actual TCP, /proc/net/tcp loopback, inherited fd checks, kernel negative mutations, source/manifest rejections and fingerprint tests. See [0.15 evidence](../validation/milestone-0.15.md). No production audit, HTTP, TLS, public service or general network capability.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.
