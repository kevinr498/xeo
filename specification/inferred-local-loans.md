# Inferred local loans (0.73 experimental)

This bounded Linux x86-64 profile extends the call-scoped stack borrow model to immutable local reference bindings with compiler-inferred last-use lifetimes. Example:

```xeo
import std.io
fn main() {
    var account = 40
    let view = &account
    io.println(*view)
    let edit = &mut account;
    *edit += 2
    io.println(*edit)
    io.println(account)
}
```

The shared loan ends at its last use, enabling an exclusive loan; the exclusive loan ends at its last use, enabling subsequent ordinary reads or writes. This is structured backward liveness over typed IR, not general lifetime inference.

## Guarantees and scope

- Exact lexical local root slots, copy-safe ordinary scalar, nominal integer, struct, enum. Mutable roots for exclusive loans. No heap/arena/affine owners or arrays.
- Local reference handle is immutable, nonescaping, not copyable, not forwardable or reborrowable. No stored fields, arbitrary reference annotation, rebind, return, subobject/index references, concurrency, FFI or arbitrary pointer operations.
- An active shared loan excludes root mutation; exclusive excludes root read, write, move, and overlapping borrow. Whole-expression conservative conflict rule, including nested direct calls.
- Branch/match joins conservatively union liveness; loops use bounded monotone fixed points; exceptional control-flow conservatively includes all catches and finally successors, including return; no unverified effect pruning.
- Limit 64 local loan bindings per function and a bounded analysis work budget. Unsupported or ambiguous cases are rejected. Existing exception-profile reference parameter restriction remains.
- Native pointer remains private to a stable stack slot, dereference uses existing checked typed value copy, no new runtime allocation, syscall or authority. This does not establish general soundness of arbitrary heap references or full lifetime inference.

## Evidence

Compiler candidate 419900ff0893d1ca4fdc78f788ab140a4ad70081 passed 255 default, 122 optional CLI and 28 optional runtime test cases, 44 prior database and 16 ordinary native artifacts byte-identical; live database tests not rerun for this local memory feature. Independent source review cleared the exact candidate. Separate actual native acceptance ran 15 positive ELF programs and rejected 28 invalid programs including branches, loops, enum and struct copies, true catch/finally paths, 64/65 limit, ownership and escape prohibition.

```sh
cargo build --release --locked
python3 validation/inferred_local_loans_acceptance.py --compiler target/release/xeo --report validation/results/inferred-local-loans.json
```

The historical stack-borrow acceptance case named `borrow-value-binding` changes from rejection in the call-scoped-only profile to an actual successful inferred local loan and dereference in 0.73. Explicit annotated local references and escapes still reject.

This is experimental. Optional managed GC remains planned separately from deterministic owned resources; general heap borrows, full lifetimes, collector and concurrency are not implemented.
