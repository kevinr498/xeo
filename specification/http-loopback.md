# Phase 0.16 — bounded native HTTP/1.1 root response on IPv4 loopback

Implemented and tested in Xeo 0.16.0. First actual HTTP request/response parser and static response path, building on [0.15 listener](loopback-listener.md). Experimental Linux x86-64 trusted fixed routine, not full RFC HTTP/1.1 compliance, generic web server, TLS or production security guarantee.

## Explicit authority and entry

```toml
[security]
default = "deny"
[network.inbound]
tcp = [18081]
```
```xeo
import std.web
fn main() {
    web.serve(18081, "Hello from Xeo HTTP!")
}
```

Exact std.web import, sole unconditional web.serve(port,literal_body) in one no-arg Unit main. Static integer literal exactly equals manifest-approved nonzero port; decoded String literal 1–1024 UTF-8 bytes. No mixed std.net/std.io, arbitrary declarations, dynamic arguments or configuration. No grant means rejection, unused grant no bind. Distinct profile preserves prior raw TCP and console outputs. Trusted startup as 0.15: no_new_privs, valid std fds0–2, close_range3+ success, fd3 AF_INET TCP nonblocking+CLOEXEC loopback bind, listen backlog1, mandatory seccomp before serving. Initial poll5000ms/POLLIN then exact fd4 accept4; one connection, not public or general network. External forwarding outside loopback guarantee.

## Exact request subset

One request only, exact byte request line GET / HTTP/1.1 CRLF. No query, alternate path, absolute URI, traversal, HEAD/POST, other version. Exact CRLFCRLF header terminator; no bare LF, folding, whitespace before colon, controls or non-ASCII values. Only four case-insensitive names Host (required once), User-Agent, Accept, Connection (optional once each). Narrow ASCII letters/dash names, duplicate and unknown rejected. Values nonempty visible ASCII after skipping leading spaces, no trailing spaces or tabs. Host exactly case-sensitive localhost, 127.0.0.1, localhost:approved-port, 127.0.0.1:approved-port. Connection if present must be close (case-insensitive). User-Agent/Accept validated but ignored. Content-Length even zero and Transfer-Encoding rejected, no request body, upgrades, cookies, authentication or broad browser interoperability. Restricted client/curl works; unsupported input closes with no response, not general RFC error handling.

## Incremental bounded input

Private BSS request4096, recv scratch512, send scratch2048 (6656 bytes). After accept change fixed pollfd record to fd4. At most 16 poll/recv attempts, exact500ms poll each, return1/POLLIN required or wait75. recvfrom fd4 fixed scratch512 flags0 null pointers. EAGAIN/EINTR retried within cap; EOF/error/impossible count or cumulative>4096 bad76 (poll readiness may fail75). Check bound prior to copy, scan terminator only through len-4. Complete marker must be final observed bytes; already received body/pipeline rejected. If exactly4096 without marker reject. No read after header completion, so later-arriving bytes may not be inspected; no second use of connection, not universal delayed smuggling detection. Checks before name/value/CRLF access. No arbitrary user buffers/request objects.

## Response and partial output

Compile-time exact HTTP/1.1 200 OK, Content-Type: text/plain; charset=utf-8, Content-Length: exact UTF-8 byte count, Connection: close, CRLFCRLF, literal body, no extra newline or request-derived header. At most 16 poll/send attempts 500ms each, return1/POLLOUT required. Copy remaining response into fixed scratch, sendto exact fd4 and buffer pointer, bounded remaining length, MSG_NOSIGNAL, null destination/addrlen. EAGAIN/EINTR retried within cap; positive partial count advances cursor/decreases remaining, then next tail copied. Zero/error/impossible count/exhaustion/poll failure74. Complete bytes accepted by kernel exits0; not proof of peer receipt or atomic delivery. No keepalive, file/assets, streaming, compression, ETag, range, HTTP2/3, auth, TLS. Bounded intended wait is 5s initial and up to 16×500ms input/output each, not hard wall-clock scheduling guarantee.

## Kernel and evidence boundary

Exact x86-64 arch and syscall numbers, default KILL_PROCESS; exit only plus poll nr7 exact fixed pollfd pointer/count1/500 or5000; accept4 nr288 fd3/null/null/NONBLOCK|CLOEXEC; recvfrom nr45 fd4/exact fixed recv pointer/512/flags0/null/null; sendto nr44 fd4/exact fixed scratch pointer/unsigned length1..2048/MSG_NOSIGNAL/null/0. Checked high halves zero and low equal or authorized range/OR. No arbitrary socket/connect/bind/listen/read/write/open/descriptor manipulation; x32 denied. BPF cannot inspect pollfd memory or send scratch contents; trusted fixed code maintains record, buffer, attempt limits and partial progress, not BPF history. No arbitrary native-code claim. Startup125, wait75, malformed76, send74, success0, forbidden syscall SIGSYS. No public firewall exposure or general security audit.

Policy profile loopback-http-one-shot, approved/effective port and bind, actual post-startup syscalls, effective canonical encoding appends HTTP-only line `network.inbound.protocol=http-one-shot-v1` plus newline. Distinct raw and HTTP fingerprints even with same approved port and no privileges expanded by editable sidecar. Read-only canonical evidence in static ELF; hash-bound reports do not replace kernel policy. Verification reports actual checks, no formal proof.

See [0.16 validation](../validation/milestone-0.16.md). Full HTTP static asset deployment, MIME/ETag/ranges, dynamic routes, TLS and multi-client server remain planned.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.
