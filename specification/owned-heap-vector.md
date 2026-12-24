# 0.78 — bounded scalar owned heap vectors

This experimental Linux x86-64 console feature adds variable-length data within a fixed, explicitly allocated capacity. It is not a general growable allocation or general List<T>. It uses the existing approved std.heap mapping ([memory.heap] pages=1..16) and deterministic affine release, with no additional mapping or syscall privilege.

Example:

    import std.io
    import std.heap
    fn main() {
        var readings: HeapVec<UInt64> = heap.vec(8)
        heap.push(readings, 42)
        heap.push(readings, 68)
        heap.set(readings, UInt64(0), 43)
        io.println(heap.at(readings, UInt64(0)))
        io.println(heap.pop(readings))
        io.println(heap.len(readings))
    }

HeapVec<T> is a distinct affine local-only type. T is exact one-word fixed-width signed/unsigned integer, Bool, or distinct nominal with that representation. No owner elements, references, strings, aggregate values, arbitrary generic specialization, vector parameters/returns, or exception-enabled vector source. A vector constructor requires explicit expected HeapVec<T> and a canonical literal capacity from 1–61; length starts zero. No inferred capacity expression, reallocation, raw pointer or foreign handle. Vector and HeapBox may coexist under the same bounded allocator, but each operation checks its exact owner kind. They cannot convert or dispatch through each other's APIs. Owning slots use existing deterministic lexical resources and move-clearing; no silent copying.

heap.len(v): UInt64 and heap.capacity(v): UInt64 read the exact present count and fixed capacity. heap.at(v,index: UInt64): T reads an initialized element. heap.push(v, value: T) and heap.set(v, index: UInt64, value: T) are standalone Unit statements and heap.pop(v): T removes the last initialized element. Mutations require a bare available mutable owner variable. Reads require a bare available lexical owner. Operand evaluation proceeds once left to right, with ownership rechecked after evaluation. Nested mutation such as pop used as an index or push value uses the current length after operand evaluation; a subsequent bounds failure is not rolled back.

Each allocated block uses the existing checked generation/occupancy header. Its payload starts with a fixed vector marker and exact primitive representation descriptor, length and capacity, followed by up to 61 initialized scalar words. All spare words start zero. The vector helpers check marker, generation, index, capacity, occupancy size and length, check the full unsigned index before addressing and validate canonical scalar words. Push writes initialized element then length, pop reads and clears the removed word, set affects an existing initialized element. The block stays at the same fixed allocated address and generation until released. Runtime representation checks enforce width/sign/Bool; same-representation distinct nominal identity is a static source typing property, not a claim that arbitrary forged memory carries independent runtime nominal IDs. No general writable-memory corruption proof or cryptographic clearing claim.

Out-of-bounds, full push, and empty pop trap with status101, invalid/stale or malformed handle/layout97, allocator exhaustion98, startup failure125. Release uses existing affine cleanup. Fatal process end is not a language-level cleanup guarantee.

The conditional console-owned-heap-vector-v1 profile embeds memory.heap.vector=bounded-scalar-v1 in its canonical capability evidence and reports maximum capacity61, bounds exit101, no reallocation. Unused vector helpers add no code or rights to legacy artifacts. This implements scoped XE-MEM-01, XE-MEM-02 and XE-MEM-03 requirements in the security charter; full dynamic collections, references into vectors, generic or resource elements, exceptions/concurrency and arbitrary growth remain unsupported.

Independent native acceptance:

    python3 validation/owned_heap_vector_acceptance.py --compiler target/release/xeo --report vectors.json

The 64-case independent suite exercises all fixed-width extrema, Bool and distinct nominal elements, exact capacity and empty/full bounds, full UInt64 indexes, nested pop/index/value sequencing, affine move/rebind, mixing with HeapBox, full allocation budget, 1,000 cleanup iterations, eight 100-step independent seeded vector models and compile failures for unsupported types, capabilities, ownership and contexts. Focused native unit tests also cover corrupt metadata, canonical representation, stale generation, exact clearing, retained header/handle and denied post-sandbox syscalls.

The compiler front end separates call and vector lowering into non-inlined helpers to preserve its default-debug-stack structural depth checks. An initial regression in a historical deep contract was corrected without increasing/lowering parser or proof budgets. Exact legacy artifact comparisons and independent source review are required; the initial failed candidate is not a release.
