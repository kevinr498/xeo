# 0.83 — bounded loopback HTTP text query (experimental Linux x86-64)

This is an explicit, compiler-sealed native localhost endpoint and an implementation of a specific XE-IN-02/XE-WEB-01 boundary. It connects bounded HTTP input directly to the contextual text encoding previously demonstrated in [0.82](html-text.md). It is not a general request handler, framework, URL parser, HTML sanitization, authentication or XSS-proof application. No application source can access the decoded value as an unrestricted string, change the route or markup, or write it into another output context.

The complete [example](../examples/http_text_query/serve.xeo) uses a sole literal endpoint:

    import std.web
    fn main() {
        web.serveTextQuery(18086, "value")
    }

The manifest requires separate explicit approval of the exact localhost port and the text query policy:

    [security]
    default = "deny"

    [network.inbound]
    tcp = [18086]

    [web.text_query]
    format = "percent-ascii-html-text-v1"

The supported source form is the exact ordinary entry point with this one literal call, one literal port and exact string field `"value"`. The manifest must match; no fallback to ordinary web, asset, console, uncontrolled file, process, or other protected APIs. Unsupported general route, handler, additional statement or capability forms reject. No public interface, TLS, persistent listener, concurrency, arbitrary routing or access policy is established by this local experimental profile.

## Exact request grammar

Admit one HTTP/1.1 GET request with literal path and exactly one text field:

    GET /text?value=<text> HTTP/1.1\r\n
    Host: localhost\r\n
    \r\n

For the encoded field, only raw unreserved ASCII letters/digits/`._~-` and exact uppercase hexadecimal percent escapes `%HH` are accepted. Encoded representations of unreserved characters are permitted as well as the raw representation; this is an explicit grammar, not a single canonical URL representation. Decode exactly once; no plus-for-space conversion. After the single decode, allow only printable ASCII (0x20–0x7e), 0–128 bytes, so the encoded field is bounded to 384 bytes. Empty value is accepted. A second percent-decoding stage never interprets the decoded data. Encoded reserved characters can appear as literal decoded text; raw extra delimiters, duplicate fields, lowercase hex letters, malformed escapes, controls, NUL, Unicode and oversize fields reject.

The profile uses the same exact bounded legacy request receiver, restricted header/framing rules, Host validation and observed trailing-data/body rejection. HTTP method, path, field spelling, CRLF and version remain exact. The original legacy HTTP assembly is structurally split without changing its concatenated emitted source. A complete observed request must pass validation, including the header block, before query decoding/escaping and before any response. Unobserved or delayed trailing data cannot be guaranteed absent; no claims about generic request smuggling or arbitrary proxy interoperability. A rejected request exits76 with no response. A receive/accept timeout or bounded incomplete request follows the existing profile's timeout outcomes (75 for the timeout). There is no HTTP request-body parser, pipelining, keepalive, URI routing, or cross-origin authorization.

## Fixed markup response

The exact fixed page contains a single paragraph in the body. The decoded text enters only that text-content boundary after complete validation and the exact five HTML escape mappings from 0.82: ampersand, less-than, greater-than, double quote, and apostrophe. Every other printable ASCII byte is copied. No request bytes enter headers, markup syntax, URL/attribute/script/CSS positions, or template evaluation.

The maximum escaped field is 768 bytes. The fixed trusted document adds 106 bytes, so body length is 106–874 bytes. The exact three ASCII decimal Content-Length digits are generated from this actual trusted length; the response has fixed HTTP/1.1 200 status, text/html UTF-8 MIME, Connection: close, restrictive Content-Security-Policy with default-src 'none', base-uri 'none', form-action 'none' and frame-ancestors 'none', and X-Content-Type-Options: nosniff. The total response fits within 2048 bytes. This CSP is an additional protective header, not a substitute for correct encoding/authorization. It is not a production transport-security claim.

The existing listener binds exclusively to the approved loopback IPv4 port, verifies startup capability enforcement, uses exact fd3/fd4 accept/poll, receives in the existing fixed 512-byte scratch, bounded 4096-byte request storage, and one-shot response send via the exact 2048-byte buffer. The native filter admits only the scoped listener/poll/recv/send/exit operations with their existing exact full-width argument checks. Read/send attempt budgets are 16 each; progress uses actual syscall results, MSG_NOSIGNAL protects send termination, no arbitrary dynamic network access or stdout. Send failure74 may deliver a prefix of a previously validated and encoded response, not atomic delivery. All defined exits clear private request/receive/send/decoded/escaped/response buffers according to the scoped native code. This is not an erasure or confidentiality guarantee: GET query strings may be logged or observed by clients, and transport is loopback plaintext.

## Validation

Security evidence names the approved distinct format, effective profile, exact path/field and maximum encoded384/decoded128/escaped768 sizes plus invalid-request76. The recorded policy and fixed endpoint are immutable native artifacts. No request data enters build artifacts or reports. No formal proof or universal XSS guarantee is claimed.

    python3 validation/http_text_query_acceptance.py --compiler target/release/xeo --report http-text-query.json

The independent native release gate passed 483 checks using only synthetic localhost requests and fresh approved ports. They compare the exact fixed response and parse the HTML separately to verify decoded content remains text. Cover every single byte encoded; every raw printable byte; input/expansion maxima; deterministic mixed encodings and context-injection patterns; fragmentation; wrong routes, fields, methods, headers, versions, body/observed trailing bytes; source/manifest errors and exact local policy. Dedicated native tests include actual timeouts, occupied port rejection, partial-send progression and failed-send prefix, private clearing, real kernel filter wrong arguments, and actual live NX/security mapping observations. Prior legacy generated assembly and native artifact comparisons are preserved. Ephemeral test ports are temporarily allocated and released before native bind, so a concurrent competing bind is possible; do not misreport startup failure as successful execution. The current native socket does not set SO_REUSEADDR: rebinding an exact recently used fixed port may fail closed while TIME_WAIT persists.

Future increments must introduce separately checked typed route/handler APIs, bounded request bodies, broader input formats/Unicode, contextual output typing, authentication/authorization, TLS, and general web components with appropriate independent positive and adversarial tests.
