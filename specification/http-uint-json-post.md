# 0.86 — native bounded typed JSON POST handler (experimental Linux x86-64)

This restricted native localhost profile demonstrates actual request-body schema validation before executing an ordinary checked application function. It is a distinct extension of the one-function [0.84 numeric handler](http-uint-query.md), not a general HTTP or JSON parser, arbitrary schema, generalized web handler, authentication, TLS, request-smuggling proof or production public service. The separate numeric GET and [bounded graph](http-uint-query-graph.md) profiles remain unchanged.

The complete [example](../examples/http_uint_json_post/serve.xeo) uses one ordinary handler and one exact literal endpoint:

    import std.web

    fn handle(value: UInt64) -> UInt64 {
        return value * UInt64(2)
    }

    fn main() {
        web.serveUIntJson(18089, "value", handle)
    }

Explicit manifest:

    [security]
    default = "deny"

    [network.inbound]
    tcp = [18089]

    [web.uint_query]
    format = "uint64-json-object-post-v1"

The compiler validates the exact literal endpoint, authorized port, literal field "value", and bare identity of the preceding ordinary UInt64→UInt64 handler. This is the same closed checked scalar leaf function and native ABI as 0.84. No helper call graph in this profile, unrelated declarations, general imports, strings/collections/ref/owners/heap/GC/DB/IO/external effects, other authority, generic routing or arbitrary user code in main. The distinct format and source method must agree; no fallback to a GET or graph profile.

## Exact bounded request and required schema

Admit exactly one HTTP/1.1 POST with literal path /number (no query). The header grammar requires exactly one local Host with the previous approved forms, one Content-Type with the exact case-sensitive value application/json (no MIME parameters), and one canonical Content-Length consisting of two ASCII decimal digits in the range 11–30. Header names are ASCII case-insensitive as in the existing checked parser, with admitted leading spacing and no trailing OWS. The existing unique optional headers User-Agent, Accept and Connection: close have their restricted grammar; duplicate mandatory or optional fields, Transfer-Encoding, Expect, unapproved headers, malformed names/values, invalid CRLF/framing, GET/unknown path, or wrong protocol/version reject.

The only admitted JSON object body is exactly:

    {"value":42}

Replace 42 with the canonical decimal representation of a UInt64, 1–20 ASCII digits, no leading zero except the sole digit 0, in range 0 through 18446744073709551615 inclusive. The nine-byte prefix and matching single closing brace are literal. There is no whitespace, BOM, string escape, extra or duplicate field, different name/case, sign, decimal point, exponent, array, nested object, trailing character or non-ASCII/control byte. The exact body length is 11–30. No arbitrary JSON structures are produced by deserialization; only one fully validated typed UInt64 enters the handler.

## Native complete-body receive

The first CRLFCRLF delimits the bounded header; the header parser cannot read into body bytes. At first delimiter detection, save actual receive progress and the remaining read-attempt counter. Validate all required headers exactly once. Compute header-end offset + declared Content-Length with checked arithmetic and require total ≤4096 bytes, reject already observed extra bytes. Continue on the same accepted fd4, same fixed 512-byte recv scratch and bounded 4096-byte total request storage, without replenishing the attempt counter. Maximum 16 poll/receive attempts across headers and body combined. Actual received byte count advances progress. Do not parse a partial body or invoke the handler until the declared number of bytes has arrived. Reject observed extra bytes beyond the declared end, early EOF/HUP or malformed body as invalid76. Timeout or exhaustion follows the bounded readiness/failure path75. No response is generated on incomplete input, malformed input or failure before a valid handler result.

There is intentionally one accepted request and then process close; this is not keepalive, pipelining, arbitrary HTTP framing, or a guarantee of detecting data not yet observed (including delayed bytes after the exact length). Complete declared body is the supported boundary; no hard I/O wall-clock deadline, general intermediary/proxy compatibility or request-smuggling theorem is claimed.

## Response and authority

After exact complete-body and schema validation, the ordinary native UInt64 handler executes by-value with native checked arithmetic. Defined arithmetic/conversion failures follow exit70 prior to any response. Success returns canonical JSON scalar decimal digits 1–20 bytes with exact computed Content-Length, application/json; charset=utf-8, Connection: close, X-Content-Type-Options: nosniff and fixed 200 status, using the existing bounded response construction and send progress. Transport failure74 can leave a prefix of an already validated response, not atomic delivery. Invalid76, timeout75 and arithmetic70 never send a response in the tested profile.

Loopback port authority, initial no_new_privs and personality gate, generated native ELF policy and exact bounded kernel seccomp policy remain the same as the existing scoped numeric listener. Accept only fd3→4, exact poll record, recvfrom fd4 exact 512-byte pointer/count, sendto fd4 exact bounded 2048-byte scratch and MSG_NOSIGNAL, exit. The POST profile adds no broader syscall or pointer authority. The private POST state, header/request/read/send/response scratch are contiguous in the bounded runtime exit clear. No secure-erasure or machine-code proof claim, no confidentiality guarantee; plaintext loopback and client-side logging remain outside these assurances.

## Evidence and validation

Security evidence names the exact approved format/method/path/field/handler/signature, Content-Type, body min11/max30, combined request cap4096, receive attempts16 and exact invalid/arithmetic exit codes. The canonical source and capability evidence are immutable native artifacts; no request data is stored in build/verification artifacts. No general formal proof for this profile.

    python3 validation/http_uint_json_post_acceptance.py --compiler target/release/xeo --report http-uint-json-post.json

The independent native gate passed 492 checks, including all256 raw single body-value bytes against a deliberately trapping handler, checked numeric boundaries and 64 deterministic arithmetic cases, strict object/header rules, duplicates/TE/Expect/malformed/oversized/truncated/observed trailing cases, 4095/4096/4097 total sizes, fragmented headers and body, actual delayed incomplete body observation with no output followed by a complete response, exact numeric JSON/Content-Length and compiler/manifest denials. Dedicated actual native tests also verify the shared receive budget with a counter sentinel that distinguishes premature exhaustion or incorrect reset from correct consumed-budget exhaustion after parsing headers; private clearing and actual kernel argument denial. The first test-only budget probe was strengthened after independent review to remove confounding timeout paths. Existing GET/numeric response assembly is exactly preserved by concatenating shared source; all previous executable artifacts are checked separately. The native test fixture reserves a unique non-ephemeral port through compilation and releases immediately before native bind; an external port competitor could still race and is reported as failure, not a counted success. Production-ready broad typed API handling requires separately verified schemas, TLS, authorization, routing, multi-request lifecycles and resource policy.
