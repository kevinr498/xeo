# Phase 0.18 — bounded sequential embedded HTML connections

Implemented and tested in Xeo 0.18.0. Extends [0.17 embedded HTML](embedded-html.md) and [0.16 restricted HTTP](http-loopback.md) with a literal bounded sequential service on one explicitly approved IPv4 loopback port. Actual repeat native accept/read/parse/send/close; one connection at a time, not concurrent, long-running, general HTTP, keepalive, public/TLS, routing or production assurance.

## Explicit entry
```toml
[security]
default = "deny"
[network.inbound]
tcp = [18083]
```
```xeo
import std.web
fn main() {
    web.serveAssetMany(18083, "index.html", 3)
}
```

Exact std.web import and sole unconditional web.serveAssetMany(port,literal_basename,literal_count) in no-arg Unit main. Exact approved literal port, valid 0.17 basename (ASCII stem plus .html, max64), integer literal count1–16. Reject dynamic/count0/>16/negative/mixed profiles or extra declarations. Port/profile/count/basename before asset loader; same secure compile-time physical sibling regular single-link UTF-8 snapshot 1..16384 bytes, digest/provenance, no runtime filesystem. Count1 still distinct profile from one-shot. Grant alone no bind. Prior raw/literal/asset/console profiles unchanged.

## Lifecycle and budget

Trusted startup unchanged: no_new_privs, std fd existence, close_range3+, exact AF_INET TCP nonblocking+CLOEXEC fd3, bind approved 127.0.0.1 only, listen backlog1, mandatory seccomp. Remaining private literal connection budget, first failure initialized0. Poll fixed listener record fd3/POLLIN count1 5000 ms then exact accept4 fd4; failure/timeout before budget completion exits75 immediately (overrides recorded prior failure). One listener bind, no concurrent processing or guarantee of queued-client fairness.

Each accepted fd4 uses prior strict GET / parser, four narrow headers Host/User-Agent/Accept/Connection, no body/CL/TE/duplicates/unknown/observed trailing bytes, max4096 request and up to16 read polls500ms/recv512. Exact precomputed HTML UTF-8, Content-Length/Connection close, <=2048 response chunks, max32 send polls500ms with checked partial progress, retry EAGAIN/EINTR only within cap. No subsequent read after header terminator, no claim delayed extra bytes always detected. Status0 complete kernel send, 74 send failure/partial prefix/budget, 75 read readiness/attempt failure, 76 malformed/oversize/bad receive (EOF may yield75 depending readiness). No response on malformed/failed input; no HTTP error body. Record first nonzero accepted status, later failures never overwrite. Every accepted client consumes budget including failures.

After accepted result exact close(fd4) once; require 0 or abort77 immediately, no retry or accept (ambiguous descriptor state). Successful close decrements count. If zero, exit first failure (0 iff all accepted clients completed). Otherwise clear contiguous request4096/recv512/send2048 bytes; reset pollfd to fd3/POLLIN/revents0. Next accepted routine resets counters, header state, response cursor and budget. No prior request state in these buffers; scratch clear not secure memory erase. fd3 closed at process exit. Fatal startup125, denied syscall SIGSYS. Count measures accepted clients, not successful quota. Initial/per-client listener wait5s plus max16×500ms read and32×500ms send per connection; max intended polling time16×29=464s, plus execution/scheduling overhead; no hard wall-clock guarantee. Failures may finish earlier.

## Kernel boundary

Same HTTP post-startup allowlist exact poll pointer/count1/time500 or5000, accept4 fd3/null/null/flags, recvfrom fd4 fixed512 pointer/len/flags/nulls, sendto fd4 fixed scratch/unsigned1..2048/flags/null destination, exit; sequential adds only close syscall3 exact fd4 high half zero. No close fd3, arbitrary descriptor manipulation, socket/connect/bind/listen/open/read/write/raw network after filter. Exact accepted fd4 and successful close required before reuse. BPF does not track count/order/history or inspect pollfd/buffer contents; trusted fixed single-threaded code enforces lifecycle, count, state reset. No arbitrary source native code, no compromised-machine-state proof. External OS forwarding outside loopback assurance.

## Evidence

Canonical effective policy appends exact lines `network.inbound.protocol=http-asset-sequential-v1` and `network.inbound.connection_budget=N` with newlines. Policy fingerprint differs by count/profile; content identity separately recorded as before. Security profile loopback-http-asset-sequential, connection_budget integer, approved/effective port and narrow close permission. Verification lists actual checks, not formal proof. Read-only policy/asset evidence, exact source/manifest/asset digests; no runtime file read or mutable report authority. Older profiles' example hashes unchanged.

See [0.18 evidence](../validation/milestone-0.18.md). No arbitrary dynamic loops, concurrency, TLS, full HTTP, public deployment, rate limiting, production assurance.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.
