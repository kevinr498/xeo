# Native web, static assets and frontend architecture (target)

None of these web features are claimed implemented by the pure native bootstrap. The early web milestone follows enforceable typed networking capabilities and resource constraints; it does not wait for self-hosting. Xeo web is a modular standard library, not a mandatory external reverse proxy, Node process or separate runtime. External services such as PostgreSQL may remain necessary.

## 1. Server and performance model

```xeo
import std.web
fn main() throws NetworkError {
    let app = web.Application()
    app.static("/", "./public")
    app.get("/api/health", fn(req: Request) -> Response {
        return Response.json({ status: "healthy" })
    })
    app.listen(8080)
}
```

The manifest must authorize the specific inbound address/port/protocol, plus filesystem capability if serving external files. Embedded assets remove that filesystem requirement. Dynamic ports checked runtime; authorizing a port does not expose it or modify firewall. Protocol implementation must use established audited parsing/crypto/TLS when appropriate; don't invent cryptographic primitives. Foundation: HTTP/1.1 with unambiguous framing, limits, request cancellation/deadlines, backpressure, bounded connection management/worker scheduling, graceful shutdown, reliable routing, keepalive, conditional/range responses, streaming and safe multipart upload. Subsequent TLS 1.3 and validated compatibility TLS 1.2, HTTP/2, WebSockets, SSE, then HTTP/3 and QUIC. HTTPS default in deployed templates; no silent plaintext downgrade. Native async platform I/O independently benchmark epoll/io_uring/kqueue/IOCP; use zero-copy file serving, read-only embedded slices, scatter/gather, buffer reuse and allocation minimization where validated. Multi-core scalability and connection pools must respect explicit bounds.

Request body/header/path/depth limits before materialization. Reject ambiguous Content-Length/Transfer-Encoding, duplicate/inconsistent framing and malformed percent encoding. Explicit multipart limits, safe temp storage under capability, cleanup on cancellation. HTTP/2 stream and header compression limits; HTTP/3 anti-amplification/QUIC limits. No arbitrary redirect destinations. Never suppress validation to benchmark better.

## 2. Asset embedding and deployment

```xeo
import std.web
let frontend = embed.directory("./dist")
fn main() throws NetworkError {
    let app = web.Application()
    app.serve(frontend)
    app.listen(8080)
}
```

Build-time embedding has declared input directory, normalized paths, safe symlink handling, deterministic content-addressed manifest, hashes and strong ETags produced per selected representation, MIME validation, optional Brotli/gzip with deterministic encoder/version configuration and explicit immutable policies only for fingerprinted assets. No unnecessary recompression of already compressed data. Deduplicate identical blobs but retain logical path/MIME metadata; preserve declared dynamic references; strip artifacts only by explicit build rules. Embed in read-only executable section where possible and serve negotiated representations without runtime decompression/unnecessary copies. Correct `Vary: Accept-Encoding`, quality negotiation, 304/HEAD/range semantics. Reject path traversal, invalid encodings and index probing; never derive filesystem path by concatenating untrusted URL. Asset build directory may contain credentials accidentally; scan outputs, reject server-only imports and explicit secret flow into browser bundles.

React, Angular, Vue, Svelte, Solid or other existing built assets can be embedded with no original build tool at runtime. One native deployable executable serves API, static assets, websocket routes and server-rendered output once supported. SPA fallback should serve only declared browser navigation routes and never mask API 401/403/404 or authorization failures. MPA, PWA, service workers, client-side routing and static generation are explicit features with cache and origin isolation. Deploy separately authorized services as needed.

```
xeo new --web | --api | --fullstack
xeo dev
xeo build --release --embed frontend/dist
xeo build --target wasm32
xeo inspect
xeo bench --http
```

CLI should preserve development capability restrictions. Watch/incremental compile, live reload, safe scoped hot replacement, production asset analysis and generated typed API clients, reports and bundle size. Nothing is "live" or "production ready" until real execution tests.

## 3. Native browser component and SSR model

WebAssembly is browser compute target; browsers do not execute native x86-64/ARM64 binaries. Minimal audited JS glue may be required for DOM/events/fetch APIs. No "JS-free" marketing unless actual measured implementation supports it. Browser target denies server-only imports and protected capabilities, performs serialization validation at boundary; code sharing is type/schema sharing, not transferring credentials. All generated client code, source maps and assets are public to browser.

Proposed component syntax:

```xeo
component Counter {
    state count: UInt32 = 0
    view {
        div(class: "counter") {
            h1("Counter")
            p("Count: {count}")
            button("Increment") {
                onClick { count += 1 }
            }
        }
    }
}
```

Formal lifecycle: deterministic initial state/properties, pure render/typed event reducer, scoped effect cleanup, key identity for lists, ownership and authorization on async calls. Reactive dependencies fine-grained; bounded scheduling; no implicit global mutable state. Evaluate static HTML vs browser compiled code vs WASM per component. Need typed props, events, composition, forms and validation, conditional/keyed list, routing, async fetch, error boundaries, accessibility/CSS, incremental DOM updates, lazy loading/code splitting. Native SSR uses compile-time template parsing, efficient context-aware escaping and serialization, static subtree optimization, stream/backpressure, composition and selectable hydration, partial updates and server forms. JS-disabled progressive enhancement where practical. No untrusted raw HTML injection except validated and explicitly authorized context type.

## 4. APIs and security by default

Shared request/response type example:

```xeo
struct CreateCustomerRequest {
    name: NonEmptyString
    email: Email
}
struct CreateCustomerResponse {
    id: CustomerId
    createdAt: DateTime
}
@post("/api/customers")
@requires(authenticated)
@requires(permission("customers.create"))
fn createCustomer(request: CreateCustomerRequest) -> CreateCustomerResponse
    throws ValidationError, DatabaseError
{ return customers.create(request) }
```

Compiler validates request schema, route parameter types, duplicate/ambiguous route patterns, unreachable handlers, explicit public or protected endpoint annotation in strict mode, undeclared exceptions/capabilities, response schema and no server-only data exposure. Generate OpenAPI/JSON schema, typed clients/errors, compatibility diagnostics and endpoint documentation. Validate network data before converting to trusted application types; no unchecked response cast. Target route analysis does not establish actual broken-access-control absence. Formal authorization proof needs policy semantics, trusted callers, reachability, and data access constraints.

Secure defaults include context-aware escaping, untrusted/validated types, secure cookie defaults, strict CORS/same-origin unless explicit, CSP, CSRF for ambient cookie authentication, host header validation, safe redirects/paths, rate-limit primitives, bounds and slow-client protections, structured secret-redacted logs, no ambient filesystem/network/env/process permissions. Browser CSP/CORS complement, not replace server-side validation and auth. Runtime targeted capability enforcement with explicit manifest and controls:

```toml
[network.inbound]
tcp = [443]
[network.outbound]
"database.internal" = [5432]
[web]
max_request_body = "2MiB"
max_connections = 10000
request_timeout = "15s"
[web.security]
cors = "same-origin"
content_security_policy = "strict"
secure_cookies = true
```

## 5. Benchmarks and stages

Equivalent hardware, workload, TLS/HTTP/security profiles, body and compression, connection/worker limits, warm/cold and concurrency settings. Compare Go net/http/Fiber, Rust Axum/Actix, Bun, Node Fastify, ASP.NET Core and Nginx (static). Report static/JSON/SSR/TLS throughput, median p95/p99, concurrency/Websockets, cold start, CPU, RAM, executable size, slow-client behavior and load endurance. Include sample sizes, commit, commands, actual protocol, security checks and limitations; no comparative faster claims without reproducible measurements.

Delivery: 1) static HTTP + capability and security regressions; 2) typed routing/API/JSON/auth/TLS; 3) production protocols/async and load tests; 4) declarative components and SSR; 5) WASM/interop/reactive clients; 6) full-stack optimization/selective hydration/security review. Each stage gated by actual runnable examples and negative testing, not documentation alone.

**0.15 implementation update:** The earlier console-only profile remains available. [One-shot IPv4 loopback listener](loopback-listener.md) adds a separate restricted source entry with one exact approved manifest port, checked literal payload, trusted startup descriptor isolation and exact kernel filter. No general networking, HTTP or public service; prior console-only limitations describe historical milestones. TCP port approval alone does not bind or change firewall rules.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.
