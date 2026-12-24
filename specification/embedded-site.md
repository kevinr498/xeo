# Phase 0.19 — fixed three-asset embedded site

Implemented and tested in Xeo 0.19.0. Extends [0.18 sequential HTML](sequential-html.md) with exactly one HTML, one CSS and one JavaScript sibling asset routed to three exact static GET request lines. Finite accepted connections on one explicitly approved IPv4 loopback port, no runtime filesystem. Not a general frontend compiler, browser-tested site, public HTTP service or production security guarantee.

## Explicit entry

```toml
[security]
default = "deny"
[network.inbound]
tcp = [18084]
```
```xeo
import std.web
fn main() {
    web.serveSite(18084, 3, "index.html", "styles.css", "app.js")
}
```

Exact sole unconditional serving call in non-generic no-arg Unit main; no other declarations, incompatible imports or computation. Literal approved single port; literal accepted count1..16; HTML/CSS/JS literal names in fixed order. Each basename max64 ASCII bytes, nonempty stem [A-Za-z0-9_-]+ and exact lowercase .html/.css/.js role suffix (distinct names). No separators/traversal/absolute/dynamic routes/names/count or extra files. All validations before any loader invocation. Grant alone no bind.

## Snapshots and actual routes

CLI check/run/build/xeoc explicit loader physical source-parent siblings, regular non-symlink single-link requirement, O_NOFOLLOW|O_NONBLOCK, matching dev/inode/link count, bounded UTF-8. Each asset1..16384 bytes, total max49152 content bytes, no directory scan, inferred dependencies, transformation or code validation. Exact snapshots for response and digest. Trusted stable build filesystem; no atomic multi-file snapshot under hostile concurrent modification claim. Output and generated sidecar collisions with manifest/source/any canonical asset rejected; unsafe nonregular outputs rejected. Deleting assets after build does not alter compiled responses.

GET / HTML, GET /<css-basename> CSS, GET /<js-basename> JavaScript, exact HTTP/1.1 request line incl CRLF. No HTML filename alias, case folding, normalization, URL decoding, query strings, trailing slash, traversal, fallback. Immutable three-entry table request pointer/length and response pointer/length, guard observed bytes>=line length+2, max3 matches. Exact selected route only; headers must pass before send. Unknown/malformed closes without response, status76 (read failure75). Same narrow Host and optional User-Agent/Accept/Connection close, no duplicate/unknown/framing/body/controls/observed trailing bytes; no universal delayed-extra-byte detection.

Precomputed HTTP200 with exact MIME text/html; charset=utf-8, text/css; charset=utf-8 or text/javascript; charset=utf-8, byte Content-Length, Connection close, exact bytes. No CSP/sanitization/browser network restriction/cache/compression/ranges/conditional requests. JS supplied content only, no native JS execution or proven safe browser execution. Browser may send unsupported headers.

## Lifecycle and kernel boundary

Same [0.18](sequential-html.md) listener fd3 and accepted fd4, exact mandatory BPF, finite literal budget1..16 accepted including failures, listener poll5s, 16 read polls500ms/recv512 cumulative4096, 32 send polls500ms/<=2048 chunks with checked progress. First nonzero accepted failure74/75/76 retained; successful close(fd4) required before decrement/reuse else abort77; listener failure before budget ends75. Zero iff all accepted sends complete, not remote acknowledgment. Between clients clear 6656-byte scratch plus 16-byte selected response pointer/length (6672), reset poll/counters, no stale route state. Not secure erase. Max intended polling <=464s plus execution overhead, not hard deadline. Same restricted kernel operations, no runtime filesystem, arbitrary sockets, public bind, keepalive/concurrency/TLS; BPF checks args not count/history, fixed trusted routine enforces finite lifecycle. Startup125, denied syscall SIGSYS; external host forwarding outside assurance.

## Evidence binding

Canonical policy includes network.inbound.protocol=http-site-sequential-v1 and network.inbound.connection_budget=N each LF; profile loopback-http-site-sequential. Separate content manifest starts xeo-site-assets-v1 LF, three HTML/CSS/JS ordered rows route<TAB>basename<TAB>decimal bytes<TAB>MIME<TAB>SHA256<LF>. Hash exact canonical bytes. Per-asset XEO_EMBEDDED_ASSET_V1 marker, read-only XEO_EMBEDDED_SITE_V1 NUL canonical bytes NUL manifest SHA NUL. CLI verifies marker/payload present in linked artifact. .assets.json format xeo-site-assets-v1 contains manifest/executable digest and ordered asset rows; provenance same rows/digest. Policy scope separate from content. Editing reports cannot change runtime. An old optional .assets.json can remain when replacing site with a non-site build; must reject as stale if executable SHA differs. No signed attestation or arbitrary deletion of user files. Verification lists only actual checks, no formal proof.

See [0.19 measured evidence](../validation/milestone-0.19.md).
