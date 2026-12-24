# Verified Xeo 0.10.0 bounded native arena — December 2026

Experimental Linux x86-64 native console compiler. No new external capabilities or system-call permissions.

- Actual unique ArenaBox<T> scalar cells, native compiler-private 128-cell BSS allocator (1,152 bytes only when used). One-based handles, move-only exact typing, actual allocation/release, zero moved slots, normal scope and function-return cleanup in reverse declaration-slot order, range/occupancy checks and reuse. Integrity exit 71, exhaustion exit 72. No source-accessible addresses or general OS heap.
- Locked Rust suite **57/57** test functions, four new with 11 positive and 48 invalid source programs, native 4,000-iteration reuse, conditional scopes, recursive transfers, scalar/aggregate return cleanup, 128/129 capacity, allocation before replacement drop, and trusted emitted-assembly invalid/double extraction and payload/occupancy clearing checks. No arena BSS when unused. Prior compiler/security checks preserved.
- Independent CLI suite **366/366** cases: 320 prior and 46 new arena tests, native repeated automatic scope/parameter/return/reassignment release, explicit drop, recursion, exact types, capacity failure and reuse, escape/alias/storage/move rejection.
- Example **8,720 bytes**, SHA-256 `4d056d7fc1c7fb387d1e10f7682ff785ac5f08ab2e0d467e1ea83c5ad02219b3` prints 42 and 1000. Hello remains **8,640 bytes**, SHA-256 `ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf`.

[Exact arena semantics](../specification/native-arena.md). No general heap, concurrency, generation-based stale handle recovery, secure erase, recoverable exceptions, generalized destructors, or formal memory-safety proof. Same narrow console sandbox; not production assurance.
