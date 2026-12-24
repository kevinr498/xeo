# Optional typed managed graph payloads (0.75 experimental)

0.75 generalizes the opt-in, bounded 0.74 managed graph collector to explicitly typed homogeneous graphs, without introducing a general managed object runtime. Untyped legacy `GcNode` remains the separate UInt64 graph profile, unchanged byte-for-byte in verified builds.

```xeo
import std.io
import std.gc
type CustomerCount = distinct UInt16
type InvoiceCount = distinct UInt16
fn main() {
    let a: Gc<CustomerCount> = gc.node(CustomerCount(42))
    if true {
        let b: Gc<CustomerCount> = gc.node(CustomerCount(68))
        gc.setLeft(a,b)
        gc.setRight(b,a)
    }
    let i: Gc<InvoiceCount> = gc.node(InvoiceCount(99))
    gc.collect()
    let child: Gc<CustomerCount> = gc.left(a)
    io.println(unwrap(gc.value(child)))
    io.println(unwrap(gc.value(i)))
}
```

Explicit `[memory.gc] pages=1..16` approval is still required. CustomerCount and InvoiceCount are deliberately distinct despite the same UInt16 representation. A typed edge, alias, child binding or rebinding between them is rejected. Several independent homogeneous graph types can coexist within this one explicitly opted-in main function.

## Exact bounded design

- Admitted payloads: Bool, checked signed and unsigned primitive integers and distinct nominal integer/Bool types. `Int64` canonicalizes to `Int`. A typed graph uses explicit `Gc<T>` annotations on all root bindings; no mixing with inferred/legacy `GcNode`. `gc.value` returns exactly T, not the representation. Homogeneous edges, aliases, children and rebinds must match the canonical logical T.
- At most 16 distinct canonical payload types, deterministically sorted by logical name, and 64 globally unique compiler registered lexical root slots, with the same cleanup rules as 0.74. No arbitrary source syntax for type IDs or raw managed runtime labels. The compiler-only synthetic typed operations are checked against ordinary types before native lowering.
- Dedicated `console-typed-managed-graph-v1` evidence profile with exact type table and root type IDs and manifest binding. Read-only type descriptors and root tags; in each occupied 64-byte cell, the previously reserved word +48 holds the type tag and +56 remains zero. The runtime validates expected root/edge/node tag, nonzero generation, occupancy, bounds, canonical Bool, exact signed extension/unsigned width, and reserved word before access. Same-type alias/link/child/rebind validated. Mark roots use expected root tag, traversed edges use parent's actual type, sweep clears payload, edges, mark, and type tag while preserving generation and retirement.
- Existing bounded explicit/pressure tracing, cycle collection, deterministic lexical root cleanup, trap99 for invalid or absent and100 for exhaustion. No widening of post-filter syscall authority. A pre-sandbox anonymous private RW non-executable mapping occurs only when checked GC operations require it, exactly within the approved page count.
- No strings, Secret or resource handles, arbitrary aggregates/Optional/recursive managed types, references, generic user functions, multiple activations, exceptions, asynchronous or concurrent collection, finalizers, compaction, incremental/background GC, or coexistence with the deterministic owned heap/arena or external network/DB capabilities. No arbitrary forged whole-heap corruption proof, formal memory-safety proof or production claim.

## Actual acceptance

```sh
cargo build --release --locked
python3 validation/typed_managed_gc_acceptance.py --compiler target/release/xeo --report validation/results/typed-managed-gc.json
```

49 independent actual native/negative cases include all payload extrema, Bool, canonical Int64 alias, nominal Bool, same-representation nominal separation, exact sorted metadata/root IDs, eight independently modeled 108-step mixed-type graphs, live alias and child cycles, pressure and exhaustion, and prohibited types/cross-type bindings/escape/authority. Separate native unit/integration test-only corrupted-tag/payload/reserved/stale-edge probes and real syscall-denial tests validate runtime enforcement. Legacy 0.74 graph build and all evidence sidecars are byte-identical; the precise limited profile remains separate.
