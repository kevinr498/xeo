# Verified Xeo 0.12.0 native finally — December 2026

Experimental Linux x86-64 native console compiler. No new security capabilities.

- Real try/finally and try/catch/finally native control flow. One finalizer body per try; execution once on supported normal, caught/unmatched recoverable error, handler rethrow or early return; inner-to-outer nested order. Three private qword pending slots preserve original return/payload/error tag. Aggregate copied result preserved. Finalizer cannot return or propagate effects; locally handled errors permitted. Fatal traps bypass; whole-source copy-only restriction remains.
- Locked Rust suite **67/67** tests passed, six new test functions with 13 positive and 31 rejected sources, exact 4,096-qword frame limit, real native normal/return/error/nested paths, local caught error preserving pending tag, fatal divide bypass and invalid pending-kind SIGILL.
- Independent CLI suite **448/448**: 409 prior (the historical unsupported-finally rejection was replaced with escaping-finalizer error rejection), 39 new finally cases. Real native ordering, return snapshots, nested recoverable paths, exact scope and effect restrictions.
- Native example **8,664 bytes** SHA-256 `9b6a36d6467a59ee5e785eaaf2459f5f58eaae681edf597974d8082fea38d099`, prints Calculation finished, 42 and Done. Hello remains **8,640 bytes** SHA-256 `ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf`.

[Exact finally semantics](../specification/finally.md). Exceptional resource cleanup, reference interactions, async, general heap and formal verification remain outside this milestone. No production assurance.
