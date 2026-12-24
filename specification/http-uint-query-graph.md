# 0.85 — bounded native typed HTTP helper graph (experimental Linux x86-64)

This extends the isolated [0.84 checked numeric handler](http-uint-query.md) to an actual compiler-checked, acyclic graph of ordinary native helper functions. It is not a general web handler, unrestricted call graph, arbitrary dynamic dispatch, machine-code proof, or production public API.

The new explicit [example](../examples/http_uint_query_graph/serve.xeo) is:

    import std.web
    fn handle(value:UInt64)->UInt64 {
        return add(double(value),double(value))
    }
    fn double(value:UInt64)->UInt64 {
        return add(value,value)
    }
    fn add(a:UInt64,b:UInt64)->UInt64 {
        return a+b
    }
    fn main() {
        web.serveUIntQueryGraph(18088,"value",handle)
    }

The manifest uses a distinct graph-specific format and exact loopback port:

    [security]
    default = "deny"

    [network.inbound]
    tcp = [18088]

    [web.uint_query]
    format = "uint64-decimal-json-graph-v1"

The former leaf endpoint and its uint64-decimal-json-v1 format remain exact and separately checked; the leaf format cannot invoke helper functions. The two formats and source methods are not interchangeable. No fallback, additional or implicit capabilities, dynamic ports/field names/handler expressions, arbitrary imports, stdout or other system effects.

## Graph admission

The source has the exact first UInt64→UInt64 handler, 1–7 additional ordinary helper function declarations, and the final main function containing the one endpoint declaration. The supplied bare handler identity must match the first checked function. All additional declarations must be syntactically reachable from that handler.

Each function is first compiled through the ordinary concrete static type checker. The graph admits only closed checked IR, with primitive integer and Bool by-value representations; each helper has 1–6 typed arguments and a primitive result. Supported function body forms: local stores, nonvoid returns, conditional control flow, typed literal/local expressions, checked unary/binary operations, checked conversions and direct calls to exact checked graph functions. Direct call validation checks receiver identity/index, exact arity and operand/result types; no generic or nominal types, aggregate values, references/owners, escaping addresses, casts bypassing checks, resource operations, IO/database/GC/heap/network capabilities, exceptions, contracts, loops, dynamic dispatch or external functions. Short-circuit and conditional control flow retain ordinary typed semantics; even code not taken at runtime participates in syntactic graph/effect validation.

The graph walks every syntactic call occurrence, including calls in all branch arms and argument expressions. A DFS detects recursion/cycles before memoized reuse and requires every declared helper to be reachable; unreachable extra helpers and cycles in dead paths reject. Graph evidence is a canonical syntactic pre-order occurrence list, not a claimed runtime execution timeline. Actual native argument expressions are evaluated according to the normal generator's left-to-right semantics.

Explicit bounds:

* 2–8 functions total, including the handler.
* Each frame's local cells and scratch ≤256 qwords.
* Combined structural checked graph nodes ≤1024.
* At most four simultaneously active handler graph function activations along a call path.
* Conservative transitive handler stack allowance ≤2048 qwords, accounting for aligned frame size, saved frame pointer, return address, outgoing alignment/padding and a syntactic-node allowance for register-argument snapshots and expression temporaries, summed along the maximal call path.
* Expanded checked syntactic work ≤4096, counting repeated child call-site occurrences and both conditional arms conservatively. Arithmetic used in these metrics is checked; overflow or unsupported bounds fail admission.

The stack allowance covers the admitted handler activation chain, not the process's entire stack or a formal machine-code stack theorem. Syntactic work is a conservative static admission metric, not a bound on CPU cycles or wall-clock time. The graph uses the ordinary shared checked native function generator, all admitted functions emitted in stable graph order with distinct native labels. The handler evaluates actual helper calls using the native calling convention. No host-side evaluator or synthetic output appears in the emitted application. Checked arithmetic/conversion failure in any reached helper follows exit70 before the response is constructed; an invalid observed request exits76 before any handler or helper runs.

## Exact endpoint and kernel boundary

The request remains exactly one bounded localhost HTTP/1.1 GET /number?value=<canonical UInt64 decimal>, complete strict observed header/body/trailing-data validation before parsing and calling the handler. The existing 0.84 canonical scalar validation, fixed JSON numeric response (1–20 digits with actual Content-Length), no output on parse failure or arithmetic trap, timeout75/send74 semantics and bounded single-use socket I/O remain unchanged. The actual response is derived from the real returned UInt64. No broader route, auth, TLS, public network, arbitrary JSON/body, URI decoding or request-smuggling guarantee.

The graph adds no new runtime syscall privilege to the exact bounded loopback fd3/fd4 policy; startup and memory/ELF hardening continue to apply. No general process or filesystem authority is introduced. The read-only source-derived graph policy and related verification/security evidence include graph count, structural and expanded node counts, activation depth, conservative stack allowance, exact ordered typed function signatures and occurrence edges; formal verification of this graph is unsupported and no properties are claimed as formally proven. The metadata represents compiler admission under the trusted frontend, not authentication of arbitrary forged externally supplied IR. Request data is not included in the report.

## Validation

    python3 validation/http_uint_query_graph_acceptance.py --compiler target/release/xeo --report http-uint-query-graph.json

The independent native gate passed 187 checks on actual localhost compiled graph applications. Tests include 96 deterministic native graph arithmetic oracles; asymmetric six-argument weighting and mixed-width/Bool branch selection to expose argument order; repeated calls and diamonds; the exact seven reachable helper positive and all-eight-reachable helper negative; depth-four positive and depth-five rejection; checked traps and short circuit; deliberately trapped helper evaluated only after valid observed input; strict header/route/body rejection; compile-only effect/cycle/closure/arity/type/frame/node/work limits; and distinct graph/leaf manifest check. The canonical tracked example's exact graph evidence identifies three functions, structural14/expanded26/depth3/stack29, and the specific ordered syntactic call occurrences. Dedicated tests also exercise actual native helpers, closed IR and exact evidence, plus existing kernel and output guards; independent live process mapping and prior executable/artifact equality are separate evidence. Ports are reserved outside the ephemeral range through compilation and released before native bind; another external process could still race, which fails the fixture rather than being counted as success.

Later work must separately support broader types, explicit justified effects and handler composition, authenticated production routing, transport security, safe schema handling and proof obligations; this milestone is deliberately scoped to a bounded pure scalar helper graph.
