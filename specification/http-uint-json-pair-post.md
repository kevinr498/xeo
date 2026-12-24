# Bounded native two-field typed JSON POST

Status: implemented experimental Linux x86-64 profile, not a general HTTP or JSON framework. It does not enable public TLS, authenticated routing, database access, proxies, multi-connection service, or NAT forwarding.

The exact manifest is deny-by-default, with a single literal approved loopback TCP port:

```toml
[security]
default = "deny"
[network.inbound]
tcp = [18090]
[web.uint_query]
format = "uint64-json-pair-post-v1"
```

The only admitted listener shape is:

```xeo
import std.web
fn handle(left: UInt64, right: UInt64) -> UInt64 {
    return left - right
}
fn main() {
    web.serveUIntJsonPair(18090, "left", "right", handle)
}
```

The handler is ordinary compiler-checked native application code, confined to the existing pure checked leaf primitive. The handler names, ordered parameter types, return type, resource limits and effect restrictions are checked; no generic or arbitrary raw request handler is admitted. The kernel sandbox remains the same limited listener profile.

## Framing and typed decoding

Only HTTP/1.1 POST /number is accepted. Exactly one approved Host, exact application/json Content-Type, and canonical decimal Content-Length in 20..58 are required; known optional headers follow the existing strict profile. No Transfer-Encoding, Expect, duplicate, ambiguous or unknown headers. Header and body together must fit 4,096 bytes, with at most 16 receive attempts across both. The entire declared observed request must be present before parsing; observed trailing bytes are rejected. No claim about trailing bytes not yet observed by the one-shot receiver.

The exact body schema is `{"left":<UInt64>,"right":<UInt64>}`. Each value consists of 1–20 canonical ASCII decimal digits, with no leading zeros except zero itself, independently checked against UInt64 overflow. No additional whitespace, escaped property names, duplicate, missing, reordered or additional fields, signs, floating-point values, arrays, objects or alternate JSON encodings are supported. First value is retained in private scratch and second must validate fully before the leaf handler executes, with left in native rdi and right in rsi. No query result is produced on an invalid request or arithmetic failure.

Success produces the existing exact decimal UInt64 JSON response with Content-Length, close, and nosniff headers. Invalid input exits 76 without response; arithmetic trap exits 70 without response; exhausted/read deadline exits 75. The profile remains one request and one connection, bounded, loopback only. This is not general JSON schema validation or a claim of universal HTTP request-smuggling prevention.

## Evidence

The previous one-field POST and GET profiles are unchanged. Root independent release builds from the reviewed early source and final test-only source produced identical compiler and xeoc bytes. Each executed 1,061 named black-box checks using real loopback native binaries, independent arithmetic oracles (including noncommutative subtraction, width and overflow), every possible byte independently in each field, malformed schema/headers, request sizes 4,095–4,097, observed trailing bytes, delayed second-field completion, exact native HTTP output and compiler/capability rejection preserving old artifacts. The dedicated Rust suite adds native kernel/sandbox and shared-budget sentinel tests. Run the independent corpus with:

```sh
python3 validation/http_uint_json_pair_acceptance.py --compiler /path/to/xeo --report pair-report.json
```

The distinct gateway design remains planned in [gateway.md](gateway.md); this profile grants no forwarding or administrative rights.
