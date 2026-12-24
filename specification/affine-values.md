# Phase 0.9 — affine scalar ownership foundation

Implemented and tested in Xeo 0.9.0, experimental Linux x86-64 compiler. Bounded `Owned<T>` value type with compile-time move checking and definite availability in the existing single-file native compiler. Builds on the [0.8 stack-borrow subset](stack-borrows.md), without allowing borrowed Owned values yet. This is affine transfer of a logical scalar wrapper, not a general resource allocator, unique heap identity, linear must-consume type, deterministic destructor, or full ownership/region proof. The original scalar types remain copyable. Previous capabilities and native sandbox remain unchanged.

## Grammar and exact types
```ebnf
owned_type = "Owned" "<" scalar_type ">" ;
scalar_type = primitive_type | primitive_backed_distinct_type ;
owned_construction = "own" "(" expression ")" ;
owned_extraction = "take" "(" expression ")" ;
```
`Owned<T>` has exactly one already supported primitive (eight integer widths, Bool, String) or primitive-backed distinct nominal scalar payload. Int64 canonicalizes to Int. `own(payload)` evaluates exactly once and wraps existing exact static scalar identity. It does not infer payload width from enclosing Owned annotation: `let n:Owned<UInt8> = own(UInt8(255))` valid; `own(255)` defaults to Owned<Int> and cannot implicitly narrow. `take(value)` consumes exactly one Owned value and yields its ordinary copyable exact scalar, also valid for temporary expressions returned from calls or own. Nominal payload retains identity and explicit unwrap requirement thereafter. No implicit wrap/unwrapping, arithmetic/comparison/printing/direct access, no nesting Owned in another Owned, struct fields, enum payloads, Optional/Result, generic aggregate args, generic explicit function args or reference types. Generic functions may spell `Owned<T>` in signatures/bodies then specialize T to an admitted scalar; no explicit Owned type argument. `Owned`, `own`, `take` reserved names. No raw pointer/unchecked cast or escape hatch.

```xeo
import std.io
fn transfer(value: Owned<Int>) -> Owned<Int> { return value }
fn main() {
    var current = own(41)
    let next = transfer(current)
    current = own(take(next) + 1)
    io.println(take(current))
}
```
Expected output 42 newline. A subsequent direct `take(current)` or use of moved next fails compilation.

## Affine move and reinitialization
Every by-value evaluation of an Owned local (including immutable by-value parameter) consumes its available whole logical value. Transfer through another binding, exact by-value function argument, return, or take is a move. A second use of that slot without definite reinitialization is a compile-time error. No copy, partial move, mutable projection, affine borrowing, or reference bound to Owned even when available. Owned slot can be immutable let or mutable var; only mutable var may be whole-reassigned. RHS evaluates and checks all uses first, then successful exact-typed assignment marks destination available. `v = v` can be a move and rebind of an available var; cannot restore a moved var from itself. Reassign from fresh own or another available exact Owned slot, and if state is maybe-moved after join, fresh assignment reestablishes definite availability. Whole live-value replacement or scope exit may discard wrapper; affine at-most-one consumption, not mandatory use. No user-visible destructor or resource cleanup; payload is ordinary copyable scalar when not wrapped and may already have copies. No claim that wrapping arbitrary equal scalars makes a globally unique identity. Non-Unit expression statement must still be handled by baseline use rules; unused bindings are allowed.

## Flow-sensitive checking
Track a may-moved set by exact unique local slot, never identifier spelling. A name read must be definitely available (slot absent from set); successful Owned move inserts it; successful exact var assignment removes it after RHS. Evaluation left-to-right; direct literal width analysis may inspect nonliteral before raw literal as before, without changing effect order. After if condition evaluation, analyze each branch from same state; join union of moved slots across continuing branches only (missing else is incoming state). Returning branch effects do not poison subsequent path; if both return, no continuing state. Exhaustive match scrutinee evaluated once, all arms start from same post-scrutinee state and union only nonreturning arms. No constant-evaluation escape: checker conservatively analyzes all structurally reachable arms regardless actual selected value. Short-circuit &&/|| checks both operands statically, merges post-left and post-right may-moved sets because RHS might not run. Owner moved only on conditionally executed RHS is unavailable afterward. Ordinary call args and constructor fields move in source order; no duplicate transfer across nested operands. Shadowed bindings get fresh slots; lexical scope prevents accessing old inner slots.

While condition must preserve incoming availability; even a statically false path is conservatively checked. Every nonterminal body backedge must preserve the computed may-moved status of all preexisting slots. Moves of outer owner require definite reinitialization before continuing backedge; loop-local owner may be newly created/moved each iteration. A body returning on every path has no backedge, but postloop state conservatively equals incoming because loop may run zero times. Previously maybe-moved owner is not made definitely available solely by a loop. No termination proof, full fixed-point analysis or generalized borrow regions. Existing 0.8 borrowing for ordinary copy values persists, Owned excluded; no alias of affine storage via ref or aggregate escapes.

## Native representation
Each Owned consumes one internal qword, same representation as admitted scalar, but distinct static type. IR MoveLocal loads available value and zeroes source slot, while static may-moved check is what enforces invalid reuse; zeroing is defensive cleanup, not cryptographic erasure or unique resource destruction and immutable String storage remains process-lifetime. own/take lower to type-checked representation transfer, not dynamic pointer conversion. Function scalar ABI and prior frame/aggregate/capability limits unchanged; no heap, allocator, release/drop, implicit security zeroization or new system capability. Runtime arithmetic traps remain fatal baseline behavior, no exceptions/destructor unwinding.

Diagnostics: MOVE-001 invalid payload/extraction/aggregate field or ref; MOVE-002 moved local use; MOVE-003 loop condition/backedge violation; GEN-001 explicit generic Owned argument; prior TYPE/NAME/PAR diagnostics for mismatches, whole-assignment/mutability, unsupported syntax.

## Evidence
53 Rust test functions passed (three new), including 17 positive and 50 rejected source programs; actual native transfer/return/match/branch/loop/nominal/generic/short circuit; trusted test-only emitted-assembly harness verifies moved source slot zeroed (not secure erasure). Independent 320/320 CLI checks (46 new) cover native moves/transfers, branch/match and reinitialization, loop/short-circuit restrictions, shadowing, nominal identity, no nested owner/ref/generic storage, use-after-move rejection. `examples/ownership.xeo` native ELF 8,616 bytes prints 42 and 2; SHA-256 `39cf2a1427cabe73b3f61286fe3f011736bada788ef152965ca4560c7c6822b4`. This is not general affine heap soundness or proof of resource cleanup.

The later [0.10 native arena](native-arena.md) implements actual allocation and deterministic cleanup through ArenaBox<T>, not a general-purpose heap.

The [0.11 exception mode](typed-exceptions.md) conservatively excludes affine owners across the whole source until exceptional resource cleanup is implemented.

The later [0.13 exceptional arena cleanup](exceptional-cleanup.md) permits local affine/arena owners with conservative whole-expression and lexical-floor restrictions in exception mode. Affine signatures, reference parameters and general ownership unwinding remain excluded.
