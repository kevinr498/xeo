# Phase 0.6 — explicit generic functions and finite monomorphization

Implemented and tested in Xeo 0.6.0, the experimental single-file Linux x86-64 compiler. This extends the [0.5 finite Optional/Result instantiation model](optional-result.md) to user-defined generic functions using closed-world compile-time specialization, not dynamic polymorphism, type erasure, a universal generic correctness proof or general constraint solver. Unmentioned baseline grammar, CLI and fail-closed console seccomp profile remain unchanged.

## Implemented grammar

```ebnf
generic_function = "fn" IDENT "<" IDENT { "," IDENT } ">" "(" [ value_parameter_list ] ")" [ "->" type_ref ] block ;
generic_call = IDENT ":" ":" "<" type_ref { "," type_ref } ">" "(" [ expression { "," expression } [ "," ] ] ")" ;
type_ref = prior_value_type | in_scope_type_parameter ;
```
One through four parameters and arguments, comma separated, no trailing generic comma. Ordinary function parameter/value-argument lists retain prior optional trailing comma. Explicit call requires `::<...>` and parenthesized ordinary arguments; the two colon tokens disambiguate comparisons. Nested built-in arguments and Int64 alias normalization retain 0.5 rules. `identity<Int>(42)`, `identity(42)` inference, named value arguments, generic function values, constraints/bounds, user-defined generic structs/enums unsupported.

```xeo
import std.io
type CustomerId = distinct UInt64
fn identity<T>(value: T) -> T { return value }
fn present<T>(value: T) -> Optional<T> { return Optional<T>.Some(value: value) }
fn main() {
    let id = identity::<CustomerId>(CustomerId(42))
    let result = present::<CustomerId>(id)
    match result {
        None => { io.println("missing") }
        Some(v) => { io.println(unwrap(v)) }
    }
}
```
Expected output 42 followed by newline.

## Concrete substitution and identity

Generic function binds ordered unique type parameters. Explicit call supplies exact arity and statically resolved legal types. Type parameters cannot conflict with primitive/intrinsic names, Unit, Optional, Result, unwrap, any, Any, main, io, underscore, global nominal/struct/enum names or any source function name. Generic function names cannot conflict with another source function, known type or reserved name. Type parameters occupy separate type namespace and may share spelling with ordinary local/value parameters.

Admissible type arguments: supported primitives, primitive-backed distinct types, finite structs/enums, Optional/Result instances and in-scope type parameters resolved through substitution; Unit invalid even if unused. Unknown/oversized nested argument rejected even if unused. Substitute exact canonical type in signature, local annotations, nested built-in type expressions and built-in qualified constructors, match qualifiers and further invocation type arguments. Ordinary expression names/field labels are not substituted. `T.V(...)` as pattern qualifier substitutes concrete enum identity; `T(value)` / `T.V(...)` as constructors unsupported. Operations must pass ordinary static checks after substitution, e.g. x+x may compile for Int and fail for Bool.

Int64 aliases normalize to Int including nested arguments. Specialization key is declaration and ordered canonical type tuple, not machine representation. Same alias tuple deduplicates; different nominal types or tuple order remain distinct. Exact-type rules, contextual direct-literal formation, overflow checks and explicit conversions persist. No implicit narrowing, nominal conversion, variance or any values.

## Deterministic expansion and validation

Expansion schedules explicit generic calls in **all nongeneric function bodies**, not only runtime-reachable main, and traverses specialized bodies transitively including statically unexecuted branches. Each canonical key is scheduled once. Clone declaration AST, substitute type positions and rewrite call sites to internal concrete identities. Normal semantic and typed IR pipeline checks every concrete signature/body/branch/type/call/return/aggregate layout/capability. No runtime generic type descriptors/erased values in typed IR. Every declared template must have at least one generated concrete specialization; unused templates fail compilation. Any requested specialization failing normal static checking rejects entire source. This does **not** prove universal well-formedness for every type argument. Trait bounds/universal checks, inference, dynamic dispatch, generic aggregates and refinement constraints remain planned.

### Work bounds and native ABI
- 128 distinct concrete function specializations per source.
- 32 first-discovery expansion levels for new keys (existing keys reuse, not graph-longest-path/runtime recursion proof).
- 512 concrete Optional/Result instances.
- 2,048 characters in a concrete type/function specialization key.
- Four type parameters/arguments maximum; prior source/token/parser bounds remain.

Direct/mutual same-instance recursion accepted under ordinary static rules. Growing Optional or doubling Result argument chains must stay within compiler expansion/layout limits or fail. This is not runtime termination or stack-depth proof. Prior acyclic eight-qword aggregate limit, mixed declaration/instance depth64, parser depth128, 4096-qword function frame persist. Ordinary ABI: aggregate input copied immediately from internal caller storage, aggregate result copied to hidden caller-owned rdi destination (five explicit args max, six otherwise). No source pointers, heap/borrowing, typed exceptions or new capabilities.

### Selected diagnostics
GEN-001: missing/wrong type args, invalid generic names, unknown/nongeneric target, disallowed argument, unsupported type-parameter constructor, unused template, expansion limit. PAR-001: malformed syntax/unsupported bounds. NAME-002: duplicate source function. Concrete type/layout/ABI/flow/pattern/capability diagnostics unchanged.

## Validation gates and evidence
1. Exact identity and ordered arguments, primitive/nominal/enum/struct/built-in types, nested alias identity and contextual literal.
2. Nested invocations/substitution/constructors and match pattern qualifiers including value parameter/type parameter shared spelling; exact arm scope.
3. Native scalar/aggregate ABI, copied values, same-key recursion and deterministic deduplication.
4. Negative arity/type/name/constraints/unused-template/invalid dead-branch cases and oversized unused type argument.
5. Bounds, capability and prior type/layout/flow/ABI tests. No universal proof or production assurance.

41 Rust test functions passed (five new), including 64 negative programs, valid 128 versus rejected 129 specialization boundary, depth and key-length cutoffs, direct/mutual same-instance recursion and concrete native behavior. Independent CLI suite passed all 185 checks (40 new generic cases). `examples/generic_functions.xeo` compiled to an 8,672-byte native Linux x86-64 executable printing `42` and `Xeo generic functions`; SHA-256 `501f76abbd17f0ca7093e1eee0b3a18d0264c9313793c858637dcc1f85e80dfd`. These validate the experimental concrete subset, not universal generic soundness, general memory/borrow safety or production security.

The later [0.7 generic-aggregate extension](generic-aggregates.md) supersedes earlier limitations on user-defined generic struct/enum declarations only; inference, constraints, heap and ownership remain planned.

The [0.8 stack borrowing reference](stack-borrows.md) adds generic pointee types in reference parameters, not reference type arguments or generic reference storage.

The [0.9 affine extension](affine-values.md) allows concrete scalar Owned<T> in generic signatures, not Owned<T> as explicit generic type argument.

The [0.10 arena](native-arena.md) allows ArenaBox<T> signatures with eligible scalar T; explicit affine type arguments remain denied.

The [0.11 exception mode](typed-exceptions.md) supports concrete nominal throws/catch type substitution in generic functions; no universal effect inference or generic proof.
