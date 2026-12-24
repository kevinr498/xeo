# 0.76 — affine by-value native heap function transfer

This is a bounded, explicitly approved Linux x86-64 console feature. The
[0.72 heap](owned-heap.md) allocator, generation validation, exact payload
size and deterministic release rules are unchanged. The existing
`[memory.heap] pages=1..16` capability and `import std.heap` are required.
A checked heap allocation expression must exist somewhere in a program with
an owning function signature. This conservative rule includes unreachable
syntax and prevents a missing linked heap runtime. It does not claim that
a particular allocation is reached.

```xeo
fn make(n: UInt64) -> HeapBox<UInt64> {
    return heap.box(n)
}
fn take(owner: HeapBox<UInt64>) -> UInt64 {
    return heap.unbox(owner)
}
fn pass(owner: HeapBox<UInt64>) -> HeapBox<UInt64> {
    let other = heap.box(true)
    return owner
}
```

Ownership of an argument is moved in left-to-right evaluation order.
The compiler invalidates the caller's source slot before invoking the
function. Parameters are immutable owning bindings. Their tracked slots
are zeroed before the native ABI spill, then populated with the incoming
handles. Ordinary return cleanup walks owning slots in reverse order,
releasing any nonzero still-live handles. A returned owner is moved
out of its slot, and the native return register is preserved across
cleanup. Unused owning parameters are thus reclaimed; returned owners
are not reclaimed by the callee. Copy-safe aggregate payloads still use
the existing exact typed copy ABI; a box itself occupies one handle
word. Ordinary calls have at most six register arguments, or five
when the aggregate result uses a hidden destination.

There is no implicit drop of an ignored non-Unit expression statement:
bind the returned owner explicitly, pass it on, or consume it. Scope
exits then release a bound still-live owner. Assignments evaluate the
RHS first, so a fresh allocation at full capacity can fail before
the old allocation is released. Reassigning a moved/empty slot and
passing an existing handle do not require an additional allocation.

The transfer profile rejects generic owning signatures/type arguments,
owner references, owners embedded in aggregates or any other owner
shape not already admitted by the checker, and whole-source
recoverable exception constructs. Existing local-only heap exception
support remains in its previous profile. Managed GC cannot mix with
this profile. No asynchronous transfer, unrestricted foreign ABI,
arbitrary forged intermediate representation, returned references,
or lifetime extension is claimed. Fatal native traps terminate the
process and its mapping is reclaimed by the OS; they do not guarantee
language-level cleanup.

The canonical profile is `console-owned-heap-transfer-v1` with
`memory.heap.ownership=affine-by-value-functions-v1`; the security
report records `heap_affine_function_transfer: true`. The profile adds
no syscall or network/filesystem privileges. Legacy programs not using
owning signatures retain their original security profile.

Native validation:

    python3 validation/owned_heap_transfer_acceptance.py --compiler target/release/xeo --report transfer.json

Checks include concrete scalar and nominal extrema, copy-safe aggregate
payloads, six-register call and hidden aggregate result ABI, bounded
recursion, exact capacity, caller/callee transfer and cleanup, eight
independent seeded ownership-binding oracles, source rejection for
duplicate/conditional moves, generic and reference/aggregate escapes,
wrong payload types, missing grants/import/allocations, and explicit
profile metadata and executable digest. Focused compiler/native tests
also probe invalid and stale handles and post-sandbox memory syscall
denials. The two local-only 0.72 acceptance cases formerly asserting
parameter and return rejection are now explicit native success cases;
four restriction cases were added, with other prior checks retained.

[0.77 whole-payload access](owned-heap-access.md) adds non-consuming copied reads and checked mutable replacement while preserving the affine ownership model.
