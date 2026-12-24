# Verified Xeo 0.9.0 affine scalar ownership — December 2026

Experimental Linux x86-64 native console compiler. No additional external capabilities enabled.

- Explicit Owned<T> wrapper for supported copyable primitive and nominal scalar payloads; one-time own and consume via take, consuming assignment/binding/call/return, static moved-slot tracking, conservative continuing-branch/match/short-circuit join, while-backedge availability agreement and reinitialization. Actual native MoveLocal clears source slot; no cryptographic erasure or resource cleanup claim.
- Locked Rust suite **53/53** test functions passed; three new functions including 17 positive and 50 invalid source programs and native transfer, return, nominal, generic, flow, and trusted assembly zero-slot test. Prior borrow, kernel sandbox, numeric/typed layout checks preserved.
- Independent CLI suite **320/320** cases: 274 prior, 46 new ownership tests, actual native moves, consuming returns, reinitialization, shadowing, branch/match and loop handling, short-circuit rejection, unsupported reference/nesting/type arguments, no unchecked casts or use-after-move.
- Native ownership example **8,616 bytes**, SHA-256 `39cf2a1427cabe73b3f61286fe3f011736bada788ef152965ca4560c7c6822b4`, prints 42 and 2. Hello remains **8,640 bytes**, SHA-256 `ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf`.
- [Exact affine-values semantics](../specification/affine-values.md). General ownership of heap resources, stored and escaping references, destructor cleanup, full effects, formal verification, web and database all remain out of scope for this milestone. Narrow console seccomp remains unchanged. Not production assurance.
