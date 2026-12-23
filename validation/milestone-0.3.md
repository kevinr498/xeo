# Verified Xeo 0.3.0 typed value structs — December 2026

The previous native console-only kernel policy and integer/nominal semantics are retained. This is a tested experimental milestone, not a production security audit or proof of memory safety.

- Declared finite nonrecursive structs; named construction with every field exactly once, static exact type checks and read-only field access. Nested structs flatten to at most eight qwords, maximum depth 64; maximum frame 4096 qwords. Unsupported mutation and aggregate comparison/printing are rejected.
- Whole-value assignment and parameter copies; aggregate return writes into caller-provided storage. Internal pointers do not escape to source values. No user-visible references, general heap, or borrow analysis.
- Rust suite **25/25 test functions** passed, including existing sandbox and numeric regressions, plus six struct tests exercising 34 compile-fail cases, frame/depth/order limits, recursive function returns, nested and multi-aggregate ABI, maximum 4096-qword frame, and value-copy behavior.
- Separate release CLI acceptance: **93/93** checks (27 baseline, 45 numeric and 21 structs). Constructor/source evaluation order, nested property of returned value, caller rebind isolation, recursive return, multiple aggregate arguments, field rejection, type distinction, cyclic layouts and unsupported operations all tested.
- Hello remains 8,640 bytes (SHA ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf). Struct example is 8,656 bytes (SHA 64ff84194e3cdd157b33ef603edce547ceb354165cf049c69c901c798bdd70c2); native Linux x86-64, direct call ABI, static no interpreter. The synthetic sample prints 42, Ada, Exampleville, and 12345. Exact sample binary and checksums are supplied in the private release archive.

See [struct semantics](../specification/structs.md). General memory/borrow ownership, user-visible refs, heap, exceptions, formal proofs, web/backend and PostgreSQL remain planned. No new external capability was enabled.
