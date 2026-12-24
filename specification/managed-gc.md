# Optional bounded native tracing collector (0.74 experimental)

Xeo's deterministic owned memory and resources remain the default. Managed memory is optional, explicitly authorized, and isolated from the existing affine ownership profile. This first implementation is a **bounded tracing collector for a concrete managed graph**, not a generalized `Gc<T>` or production garbage collector.

```toml
[security]
default = "deny"
[console]
stdout = true
[memory.gc]
pages = 1
```

```xeo
import std.io
import std.gc
fn main() {
    let anchor = gc.node(UInt64(42))
    if true {
        let other = gc.node(UInt64(68))
        gc.setLeft(anchor, other)
        gc.setRight(other, anchor)
    }
    gc.collect()
    let alias = anchor
    let child = gc.left(alias)
    io.println(gc.value(child))
    io.println(gc.value(anchor))
}
```

The output is 68, then 42: the reachable two-node cycle survives collection even after a local binding goes out of scope. Unreachable cycles can be reclaimed.

## Resource model and authority

- Exact `[memory.gc] pages=1..16` is explicitly approved. Only a used managed operation causes a real pre-sandbox private anonymous RW, non-executable mapping. No new post-filter syscall authority.
- A concrete opaque `GcNode` has one UInt64 payload and two optional checked outgoing graph edges. No resource handles, Secret values, user destructors, native pointers or arbitrary casts. It is a separate managed profile; mixing the owned heap, arena, networking, DB, user functions, exceptions, references, arrays, structs/enums, or arbitrary managed graph types is rejected.
- All GC operations occur in one main activation. Local roots are compiler registered, globally unique lexical slots (up to 64; no shadowing). A declared graph root may be copied to another root; mutable graph bindings may be rebound. Scope exits clear roots, including branches, loop iterations, and bare main returns. No root escape or untracked managed temporaries. Ordinary scalar expressions stay compiler typed.
- Exact 64-byte cells, 64 to 1,024 slots given the approved page budget. Opaque packed handle validates slot, occupied state and current nonzero generation before access; maximal generation is retired instead of wrapping. No general memory or latency bound on an entire process is asserted.
- Methods: `gc.node(UInt64)`, `gc.value(root)`, `gc.setLeft(root, child)`, `gc.setRight(root, child)`, `gc.clearLeft(root)`, `gc.clearRight(root)`, `gc.hasLeft(root)`, `gc.hasRight(root)`, `gc.left(root)` and `gc.right(root)` in direct root binding/rebinding. Missing child and invalid internal handle terminate with status 99. `gc.collect()` is explicit; allocation pressure triggers the same collector. Exhaustion terminates with status 100. The old root remains live during reassignment allocation, so pressure may conservatively exhaust rather than prematurely free the previous value.
- The single-threaded collector traces precisely from the 64 root table slots to reachable nodes, marks to a bounded fixed point and sweeps unreachable cells, including cycles; payload/edges/mark state are cleared before reclamation. This is lexical-root tracing, not last-use GC; no asynchronous, concurrent, generational, incremental, background or compaction collector. Native routines use a deliberately private internal ABI, preserve callee-saved registers and do not call external native code or aligned-stack SIMD operations.
- This experimental implementation is not a general memory-safety or formal proof. Compiler and native runtime trust boundaries are documented; the feature does not provide a raw allocation/free escape hatch.

## Verification and release gate

Root independent acceptance executes actual native ELF binaries and checks 38 named cases: differential 85-step, eight seeded graph models, edge-only retention, cycles and branch/loop root cleanup, both capacity sizes, missing-child/exhaustion traps, 64/65 root limit and rejected authority/escape/unsupported operations. The separate compiler integration suite includes test-only malformed and stale generation probes plus real post-filter syscall denial. Existing code generation without this capability is unchanged in verified legacy examples.

```sh
cargo build --release --locked
python3 validation/managed_gc_acceptance.py --compiler target/release/xeo --report validation/results/managed-gc.json
```

The optional collector is not needed for deterministic resources; their cleanup and affine ownership remain distinct. General typed managed memory and coexistence with other capabilities are planned separately.

The later [0.75 typed managed graph profile](typed-managed-gc.md) adds explicit `Gc<T>` for the admitted scalar and distinct nominal types while leaving this legacy UInt64 profile unchanged.
