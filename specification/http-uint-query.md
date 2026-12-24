# 0.84 — native checked numeric HTTP handler (experimental Linux x86-64)

This is the first narrow, actual application-defined compiled handler in Xeo's local HTTP profiles. Unlike the fixed [0.83 HTML text endpoint](http-text-query.md), it executes a developer-written, ordinary statically typed function directly in native machine code after validating the whole observed request. It is not a general web framework, arbitrary JSON, unrestricted handlers, general routing, authentication, TLS or public production serving.

The complete [example](../examples/http_uint_query/serve.xeo) is:

    import std.web

    fn handle(value: UInt64) -> UInt64 {
        return value * UInt64(2)
    }

    fn main() {
        web.serveUIntQuery(18087, "value", handle)
    }

The explicit manifest is:

    [security]
    default = "deny"

    [network.inbound]
    tcp = [18087]

    [web.uint_query]
    format = "uint64-decimal-json-v1"

The exact source consists of one ordinary preceding handler and the main entry function with a sole literal endpoint declaration. The port is the one manifest-approved loopback port, the field is exactly the literal string "value", and the third argument is the precise bare handler identity, not a runtime expression or function pointer. The handler has exactly one by-value UInt64 parameter and one UInt64 return; no generic parameters, contracts, throws, references or other function declaration are admitted. The compiler uses ordinary specialization and static type checking with an additional closed checked-IR boundary. Allowed IR covers concrete checked integer/Bool scalar operations, local stores, returns and conditional control flow, checked unary/binary operations and conversions. Bounded frame locals plus scratch use at most 256 qwords; AST/IR node limits are 512. No loops, calls (including pure helpers in this first slice), recursion, arbitrary string/array/aggregate/nominal/ownership/GC, database, untrusted pointer, IO, general network effects or other imports/capabilities. Inadmissible operations are rejected even in unreachable code.

The compiler extracts the actual checked native handler function fragment and invokes it by the native scalar calling ABI (UInt64 parameter in rdi, result in rax). No interpreter or host evaluator supplies a synthetic result. The user can use ordinary supported checked arithmetic, branches, local assignments and checked conversions; any arithmetic integrity trap terminates before output. A dynamic handler is not a grant of other application authority.

## Input and response

The exact request is:

    GET /number?value=<digits> HTTP/1.1\r\n
    Host: localhost\r\n
    \r\n

Use the same existing bounded HTTP receiver, strict header/framing/Host validation and observed trailing/body denial. Accept exactly one GET path and field. The field is 1–20 ASCII decimal digits, with leading-zero rejection except the sole digit "0". Reject empty input, signs, percent escapes, decimal points, exponent syntax, whitespace, duplicate/extra fields, control and non-ASCII bytes, extra delimiters, malformed HTTP and numeric overflow. Validate the complete observed request first, then parse with checked UInt64 multiply/add. The mathematical range is 0 to 18446744073709551615 inclusive. Malformed observed request or input terminates76 before the handler runs. Unobserved delayed data is not a claimed guarantee; no general URI decoding or request-smuggling theorem.

The compiled handler executes only after input validity. Checked overflow/underflow, division or remainder by zero, invalid checked narrowing/sign conversion and related defined arithmetic traps terminate70 with no response. The normal handler result is rendered natively as canonical decimal digits (exactly 1–20 bytes, including the sole digit "0", no signs/leading zero/newline). The actual result bytes form the JSON scalar body, not an arbitrary JSON object or full schema serialization. The Content-Length is computed from the exact digit count; static headers include HTTP/1.1 200 OK, application/json; charset=utf-8, Connection: close, and X-Content-Type-Options: nosniff. No input or result bytes are used in any header except the trusted computed length. The complete bounded response is constructed before sending. The existing fixed 2048-byte output scratch and exact kernel send permissions are preserved.

The isolated native listener binds only the explicitly approved loopback IPv4 port, startup checks and exact post-filter syscall/argument restrictions remain in force. Bounded existing poll/accept(fd3→fd4)/receive into fixed 512-byte scratch/4096-byte total request/send through fixed 2048-byte buffer and exit; read/send attempt bounds 16 each; no general file or network access/console stdout. Receive/accept timeout75, send transport failure74 may deliver a prefix of an already validated canonical response, not atomic delivery. The existing no-reuse listener fails closed on an unavailable port; no persistent server or deadline guarantee. Private buffers are cleared along the defined runtime exit paths; no universal memory-erasure/side-channel proof, no assertion of confidentiality, and GET inputs may appear in logs.

## Evidence and validation

Security evidence identifies the distinct format, exact path and field, exact handler name and UInt64→UInt64 signature, input digit bound20, handler frame bound256 qwords, IR node bound512, and invalid-request76/arithmetic70. The bound checked native handler and policy are part of the generated executable. No request data is logged or embedded in build evidence; no general formal verification claim for this profile.

    python3 validation/http_uint_query_acceptance.py --compiler target/release/xeo --report http-uint-query.json

The independent native release gate passed 554 checks: all 256 raw bytes against a deliberately trapping handler, mathematical extrema and decimal length boundaries, 96 deterministic model-checked arithmetic/branch/conversion cases, exact response JSON and content length, real native overflow and zero-divisor before any response, strict malformed input/header/body/trailing, capability/handler IR source and manifest rejection. Dedicated native tests additionally prove actual application function execution, exact frame/node negative checks, partial send progression/transport failure, private buffers and actual denied syscall argument variants, and observed live process maps NX/no W+X/NNP/seccomp. The corpus reserves non-ephemeral port through compilation, then releases immediately before native bind; an external competitor could still race in that interval, which must be reported as failure rather than treated as success. Independent review found no production drift between the early source and final test-only change. Previous checked generated code and artifacts are verified separately. The first independent corpus invocation had a Python string-format construction error generating the modulo case, not a compiler or native assertion failure; corrected the harness and reran the entire corpus.

Future stages need bounded acyclic pure helpers and broader typed return values, structured errors, native schema validation, authenticated routes and TLS/authorization under their own explicitly tested authority model.
