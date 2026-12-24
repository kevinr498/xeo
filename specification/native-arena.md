# Phase 0.10 — deterministic allocation in a bounded native scalar arena

Implemented and tested in Xeo 0.10.0, experimental Linux x86-64 compiler. A real dynamically allocated unique owning cell from a fixed, compiler-private, single-threaded native arena. Extends [0.9 scalar affine move checking](affine-values.md) and uses existing native Linux x86-64 backend. This is a 128-cell executable-local allocator, not OS heap/malloc, general recursive memory, garbage collection, concurrent allocator or production memory-safety proof. Existing console seccomp and capabilities unchanged; no new syscall or runtime privileges.

## Grammar and exact ownership types
```ebnf
arena_type = "ArenaBox" "<" scalar_type ">" ;
scalar_type = primitive_type | primitive_backed_distinct_type ;
allocate = "allocate" "(" expression ")" ;
extract = "extract" "(" expression ")" ;
drop = "drop" "(" expression ")" ;
```
ArenaBox<T> owns exactly one private live cell containing an existing primitive or primitive-backed nominal scalar (including immutable String). `allocate(value)` evaluates once, allocates a currently free slot, installs exact payload and returns owning handle. Payload type inferred from actual expression (no implicit contextual width, use `allocate(UInt8(255))`). `extract(box)` consumes ArenaBox, releases cell, returns ordinary exact scalar. `drop(box)` consumes and releases, returns Unit. Temporary `extract(allocate(42))`, passed/returned owners and explicit drop valid. No raw payload read/mutate without consuming; reallocate extracted scalar if needed. Handle cannot compare/print/cast/address arithmetic/unwrap/take. Distinct scalar identity remains after extract. Int64 alias normalizes. ArenaBox and Owned are incompatible; no nesting either wrapper, aggregate payloads/fields, Optional/Result or reference parameters/borrowing; no explicit generic type arguments ArenaBox (or Owned). Generic function signatures ArenaBox<T> can concretize legal scalar T. ArenaBox/allocate/extract/drop reserved names. Existing unused non-Unit expression statements rejected.

```xeo
import std.io
fn replace(box: ArenaBox<Int>) -> ArenaBox<Int> { return allocate(extract(box) + 1) }
fn main() {
    var box = allocate(41)
    box = replace(box)
    io.println(extract(box))
}
```
Expected output 42 newline.

## Move checking and deterministic release
Same conservative per-slot may-moved analysis as 0.9 for ArenaBox: every local by-value use moves; exact argument, binding, return or extract/drop consume whole owner; use after move fails compile. No borrow or alias to cell, no implicit copy/aggregate escape. On initializing/reassigning mutable slot RHS evaluates first; old live handle released only afterward, then new handle stored. Self-move/rebind of available var clears source then stores handle without duplicate release; moved var cannot reinitialize from itself, but fresh exact ArenaBox restores availability. If arena full while RHS allocates, fatal exhaustion may occur before prior destination is released; explicit drop/extract first if necessary. A scope may discard live owner; compiler, not user, releases cell on normal scope exit. Affine at-most-one consumption, not must-use linearity. External scalar copies/equal content unrelated to owning one particular cell.

At function entry every declared ArenaBox handle frame slot (including branch-local and parameters) zero-initialized before parameters copied. Slot zero is compiler-only sentinel for moved/uninitialized/no owner. MoveLocal loads one handle and zeros source. Normal nested scope/match-arm exit releases live local handles in reverse declaration-slot order, including loop-body fallthrough before next iteration; each cleanup skips zero, otherwise clears slot before invoking native extraction/release. Function epilogue releases all remaining live arena slots including parameters and locals (zero skips already cleaned, moved or unentered branch). Explicit returns evaluate/move returned owner or scalar before cleanup; preserve return register through cleanup; aggregate non-owner return already copied into caller destination. For branch-dependent maybe-moved state static checker denies later use but runtime sentinel still releases cell only on path actually retaining it. Early return jumps to shared epilogue. Cleanup deterministic by reverse slot order, not generalized destructor callbacks or guaranteed reverse allocation time across reassignment. No recoverable exceptions/cancellation yet; fatal integrity/overflow/exhaustion terminates process without promising normal cleanup.

Branch/match joins, conditional short-circuit, loop condition/backedge availability rules and lexical unique slots unchanged from 0.9. Temporary owning handles pass through typed consuming paths only; no arbitrary handle storage/implicit duplicate. Function return transfers ownership into caller, callee no release of moved handle. Recursive frames share bounded arena while owning distinct available cells. Old heap-like use-after-free impossible in this restricted source model if checks/lowering correct; no broad proof claim.

## Native layout and failure behavior
Single-threaded process-local allocator in native BSS: 128 qword payload slots (1,024 bytes) plus 128 one-byte occupancy entries (128 bytes), initially zero. 1,152 bytes total arena backing; included only when compiled operations require it. Handle is opaque one-based index 1–128 held in one qword; no source-expressible integer or pointer representation. Allocation scans ascending for first free occupancy=0, validates encountered occupied marker=1 otherwise integrity abort, writes scalar and occupied=1, returns index+1; no free slot -> fatal exit status 72. Extraction/drop rejects handle zero or unsigned out-of-range, requires occupancy=1 before read, loads scalar, zeros payload and occupancy to free slot. Invalid handle/occupancy -> fatal exit status 71; no typed exception. Compiler cleanup sentinel zero is skipped, but explicit native extraction never accepts zero. Reuse deterministic; zeroing slot isn't cryptographic secure wipe (scalar/String copies and immutable process-lifetime data may remain). No generation field: a hypothetical forged stale index after cell reused isn't independently distinguishable; safe source can't forge handles or reuse moved values. Runtime range/occupancy defense tests do not prove all corrupted machine states recoverable. No arbitrary native pointer or allocation escape. Prior stack/ABI limits remain; no system allocator, mmap, new syscall, thread or GC. ArenaBox one-qword owner transferred in scalar ABI; aggregate values still finite copy-only. Runtime helper+BSS absent if no compiled use needs it.

## Acceptance and implementation evidence
57 automated Rust tests passed (four new test functions, 11 compile-positive, 48 compile-negative, three native tests); 4,000-iteration scope reuse including branch/match/reassign, recursive owner transfer, scalar/aggregate return cleanup, 128 live succeeds/129th fatal72, replacement allocation at full fatal72; trusted test-only emitted assembly zero/129/-1/duplicate extraction fatal71 plus payload and occupancy clearing, absent arena BSS for no use. Independent CLI suite 366/366 (46 new): direct allocation/extract, exact widths, nominal and generic, thousands of scope/parameter/return/reassignment/drop reuses, recursive owner transfer, capacity and RHS-before-drop traps, invalid escape/ownership/type/reference/storage rejection. `examples/arena.xeo` 8,720-byte static ELF SHA-256 `4d056d7fc1c7fb387d1e10f7682ff785ac5f08ab2e0d467e1ea83c5ad02219b3`, output 42 and 1000; hello unchanged. No proof of general memory safety or production readiness.

The [0.11 exception mode](typed-exceptions.md) conservatively excludes arena owners across the whole source pending actual exceptional cleanup.

The later [0.13 exceptional arena cleanup](exceptional-cleanup.md) permits local affine/arena owners with conservative whole-expression and lexical-floor restrictions in exception mode. Affine signatures, reference parameters and general ownership unwinding remain excluded.
