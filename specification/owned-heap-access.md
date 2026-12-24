# 0.77 — non-consuming typed owned heap access

The [bounded heap](owned-heap.md) and [affine function transfer](owned-heap-transfer.md)
profiles now admit two new operations when the application explicitly imports
`std.heap` and grants `[memory.heap] pages=1..16`. This remains a bounded Linux
x86-64 native console profile; a checked allocation expression is required.

```xeo
var owner = heap.box(UInt64(42))
let previous = heap.peek(owner)
heap.replace(owner, heap.peek(owner) + UInt64(26))
io.println(previous)            // 42
io.println(heap.peek(owner))    // 68
io.println(heap.unbox(owner))   // 68
```

`heap.peek(owner)` takes an exact bare initialized available lexical owner
name (immutable or mutable; a concrete by-value function parameter is also
permitted). It returns an independent copy of the exact payload type T.
It does not consume the owner, copy the affine handle, create a loan, or
return a pointer to the heap.

`heap.replace(owner, rhs)` is a standalone Unit statement and takes an exact
bare available mutable owner variable. Immutable parameters must be moved
into a mutable local before replacing their payload. The complete RHS is
evaluated exactly once with the expected type T, before loading the target
handle for the native write. The checker rechecks owner availability after
the RHS, including nested calls and possible short-circuit moves. A RHS may
peek the same owner or consume a different owner. A RHS that may consume
the replacement target is rejected.

The replacement preserves the original handle, index, generation, size and
occupancy; it does not allocate another block. The native helper validates
the exact generation, bounded index, occupied header and exact 1–64 word
payload size, clears the 64 payload words, then copies the complete checked
typed value from caller-owned scratch storage. Peek copies the validated
initialized words into independent caller scratch. The closed compiler
model cannot alias a heap pointer as the copy source/destination. This
clearing is not cryptographic secure erasure: copies may exist elsewhere.

The profile rejects arbitrary owner expressions, references, non-copy
payloads, nominal mismatches, const target replacement, escaped owners,
generic owning signatures, the new access operations in exception-enabled
source, and mixed managed-GC operations. Existing local heap exception
support in the old profile remains unchanged. Invalid native handle or
size fails97, exhaustion98, and startup enforcement failure125. Pure
replacement does not allocate and succeeds at the full existing heap
capacity if its RHS itself does not allocate.

The canonical security profile `console-owned-heap-access-v1` records
`memory.heap.access=copy-peek-whole-replace-v1` and
`heap_copy_peek_whole_replace: true`. A program also using ordinary affine
function transfer retains its transfer evidence. The helpers are linked
only when checked access is used, and do not grant any new syscall,
mapping, file, network or process authority. Existing heap and managed
profile binaries and reports remain byte-identical when access is unused.

Native validation:

    python3 validation/owned_heap_access_acceptance.py --compiler target/release/xeo --report access.json

The independent suite executes 51 cases, including all fixed-width scalar
boundaries, nominal and Bool payloads, 64-word array-of-struct copies, actual
full-capacity mutation, immutable parameter reads, moved parameter writes,
RHS order and exact copy independence, eight seeded 90-step differential
models with saved snapshots, exact profile evidence, and source rejections
for move/escape/type/capability/exception violations. Native unit tests
also probe malformed handle/header metadata, stale generation, exact
padding clearing and post-sandbox syscall denial.

[0.78 bounded scalar owned vectors](owned-heap-vector.md) provide a distinct affine local type with length-tracked scalar storage and checked element access, without changing HeapBox access semantics.
