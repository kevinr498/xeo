# Verified Xeo 0.13.0 exceptional arena cleanup — December 2026

Experimental Linux x86-64 native console compiler. No new security capabilities.

- Actual native scope release of local ArenaBox cells on recoverable error/return transfers before catch/finally, reverse declaration-slot order, zero-sentinel once-only release; exact payload/tag and successful scalar/Unit status preserved. Independently identified normal-epilogue status clobber corrected before freeze. Restricted local affine ownership; no cross-try outer affine moves/rebind, no expression containing both affine activity and declared-throwing call, no affine signatures or reference parameters in exception mode. No general resource unwinding.
- Locked Rust **72/72** tests passed, five new with 14 positive/27 rejected source cases, native 3,000-iteration multi-path cleanup and reuse, 127/128 live cells reclaimed before handlers/finalizers, full protected region release before return finalizer, nested/rethrow/recursive paths and exact payload/status preserved.
- Independent CLI **481/481** cases: 448 prior (historical whole-source affine restrictions replaced by currently unsupported cross-region movement/partial-effect restrictions), 33 new. Native thousands of cleanup iterations, success scalar/Unit, nested cases, full-slot reuse and exact conservative rejection.
- Example **8,712 bytes** SHA-256 `268f1a19d22b2086b9f8d99f157162af0d64935c869d739db4586dc7d5e979f3` prints 1000 and Still available. Hello **8,640 bytes** SHA-256 `ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf`.

[Exact exceptional cleanup semantics](../specification/exceptional-cleanup.md). General resource/destructor unwinding, arbitrary expression cleanup, affine signature/ref interaction, heap and formal verification remain future work. No production assurance.
