# Phase 0.8 — call-scoped stack borrowing

Implemented and tested in Xeo 0.8.0, experimental Linux x86-64 compiler. Limited whole-local shared/exclusive loans on initialized finite values, not generalized ownership/moves/regions/heap. Parameter-only references and explicit direct-call borrows preserve static type and prevent storage/escape. Existing console seccomp and finite copy-value model unchanged.

```ebnf
parameter = IDENT ":" [ "&" [ "mut" ] ] value_type ;
borrow = "&" [ "mut" ] IDENT ;
deref = "*" IDENT ;
deref_assignment = deref ( "=" | "+=" | "-=" | "*=" | "/=" | "%=" ) expression ;
```
A borrow is valid only as an argument exactly matching a reference parameter; shared `&T` requires `&local`, exclusive `&mut T` requires `&mut local` with mutable `var`. No automatic shared/exclusive coercion, no borrow of a temporary/field/index/dereferenced parameter, no forwarding/reborrow, no reference-to-reference. No local/reference result type, field/enum/generic storage, reference cast/comparison/print/address arithmetic. Explicit dereference reads an exact by-value copy, including whole finite aggregate; use `(*p).field` or `*p.field` for read-only field extraction from such copy. Whole `*p = value`, checked integer compound assignment allowed only on exclusive parameter and exact pointee type. References themselves immutable and cannot rebind. Parentheses around a supported borrow or dereference do not change its AST place identity. Newline is whitespace; use a semicolon when a dereference-leading statement could be absorbed as multiplication after a preceding expression. `mut` is reserved. `&T` pointee may be any existing admissible non-Unit value type, including specialized user/builtin aggregates; generic function `fn read<T>(x:&T)->T` specializes pointee type, never reference type argument.

```xeo
import std.io
fn bump(x: &mut Int) { *x += 1 }
fn read(x: &Int) -> Int { return *x }
fn main() {
    var n = 41
    bump(&mut n)
    io.println(read(&n))
}
```
Expected output 42 newline.

## Whole-call loan rule

Each borrowable root is exact initialized local slot in current activation (including immutable by-value parameter for shared loan). Mutable reference requires mutable local var; ordinary lexical scope and exact nominal/aggregate type equality enforced. No pointers to callee locals can escape. Pairwise sibling check at each direct-call loan, conservatively over **entire argument list**, not only later arguments: shared conflicts with any nested/direct exclusive borrow same slot; exclusive conflicts with any other same-slot read/copy or borrow (shared or exclusive), including argument before it. IR scan includes all sibling nested calls, constructor fields, unary/binary/short-circuit, conversion, field-base and similar expressions regardless execution path. Repeated shared refs same root allowed; distinct local roots disjoint. Sequential nested calls with no direct outer loan checked independently; their calls finish before subsequent argument evaluation, so mutations allowed and earlier by-value snapshot must retain value. Loan itself available only as internal call argument, ends on return. No user reference forwarding means callee's ref params point only to caller activation and cannot alias its own local slots; inductively exclusive params disjoint from all other live reference params, shared params may alias each other. No dynamic borrow checking or full region inference; conservative rejections intentionally trade convenience for bounded safety.

## Native ABI and scope

Compiler generates address of whole pinned caller stack slot; reference parameter occupies one internal qword, ordinary ABI register and immutable pointer slot in callee frame. Source cannot inspect address. Scalar deref loads typed value, aggregate deref copies whole object to own scratch prior to expression use. StoreRef evaluates RHS first, then loads trusted pointer from parameter slot and stores scalar or complete aggregate; checked compound captures previous typed value and checked operation. By-value aggregate args snapshot into independent caller scratch at their exact left-to-right evaluation point, before later args may make nested mutation; callee copies its own aggregate args as before. Aggregate result copy into caller-owned rdi return destination (five explicit args max; six otherwise) never returns internal pointer. 4,096-qword frame includes pointer slots/snapshot/deref temps, prior 8-qword finite aggregate and layout rules persist. No pointer arithmetic exposed, no arbitrary casts, no local ref storage or pointer returns, no heap, FFI, user-managed destructor, move semantics, escaping borrow or concurrency. No general memory-safety/formal proof yet.

Diagnostics: BORROW-001 forbidden reference value use, borrow shape, forwarding or deref nonreference; BORROW-002 mismatch mutability/immutable local/mutate shared; BORROW-003 overlap same root; PAR-003 assignment target not whole variable or dereferenced parameter; baseline TYPE/NAME/PAR diagnostics for pointee/type/scope/invalid syntax, invalid assignment or unsupported ref type, frame and ABI. TYPE-004 for type mismatch.

## Validation

50 Rust test functions passed (four new), 59 invalid programs, 11 positives, native scalar/aggregate/enum/generic references, six explicit parameters, sequential nested borrow calls, shared duplicates, aggregate snapshot before later nested mutation and trapped overflow. Independent CLI suite 274/274 (45 new) including duplicate shared, disjoint mutable, both argument orders, nested sibling read/borrow conflict, scope shadowing, no escaping/reference storage/forwarding/subobject, nominal identity, actual scalar and aggregate mutation, generic pointee, by-value snapshots and checked arithmetic trap. The example `examples/borrowing.xeo` is 8,632 bytes, SHA-256 `e2cc4dd9fe53624deb8608242a082e70c07712387185623a63564ace22cdc4d2`, prints 42, 52 and Ada. These validate the limited call-scoped borrow checker and native ABI, not generalized ownership, heap memory safety or formal proofs.

The [0.9 affine scalar wrappers](affine-values.md) cannot be borrowed, stored in references or reborrowed.

The [0.10 arena owners](native-arena.md) are deliberately excluded from reference parameters and borrowing.

The [0.11 exception mode](typed-exceptions.md) conservatively excludes reference parameters across the whole source until combined effect/borrow safety is implemented.

The later [0.13 exceptional arena cleanup](exceptional-cleanup.md) permits local affine/arena owners with conservative whole-expression and lexical-floor restrictions in exception mode. Affine signatures, reference parameters and general ownership unwinding remain excluded.

The later [0.73 bounded inferred local loans](inferred-local-loans.md) extend this initial call-only profile to nonescaping immutable local reference bindings and conservative last-use liveness; exception-enabled source still disallows reference parameters.
