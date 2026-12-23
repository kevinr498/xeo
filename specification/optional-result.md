# Phase 0.5 — built-in Optional and Result values

Implemented and tested in Xeo 0.5.0, the experimental single-file Linux x86-64 compiler. This increment adds finite, statically typed absence and success/failure values to the [0.4 finite algebraic enum/match subset](enums-match.md). It does not introduce user-defined generics, typed exceptions, heap allocation, arbitrary variance, or a nullable/any type. Unmentioned baseline semantics, CLI and fail-closed seccomp profile remain unchanged. This is a closed built-in specialization mechanism, not general parametric polymorphism or a new memory safety proof.

## Implemented grammar

```ebnf
builtin_instance = "Optional" "<" value_type ">"
                 | "Result" "<" value_type "," value_type ">" ;
value_type       = primitive_type | distinct_type_name | struct_type_name | enum_type_name | builtin_instance ;
construct        = builtin_instance "." variant_name "(" [ IDENT ":" expression [ "," ] ] ")" ;
match_arm        = [ builtin_instance "." | enum_type_name "." ] variant_name
                 [ "(" [ binders ] ")" ] "=>" block ;
```

The compiler owns the declarations and fixed named payload shapes:

- `Optional<T>.None()`, `Optional<T>.Some(value: T)`.
- `Result<T,E>.Ok(value: T)`, `Result<T,E>.Err(error: E)`.

Arguments must be explicit at construction as well as type annotations; no generic inference. The names Optional and Result are reserved for these built-in type constructors; declarations of user nominal types, structs, enums, functions, parameters, local variables and pattern binders cannot reuse them. User-defined type parameters are not supported. Existing enum rules apply to qualified constructors, named initialization, exhaustive match, arm binders and optional qualifier on the match pattern. Generic argument lists have exact arity, no trailing comma; named initialization and match binding allow trailing commas as in enums. Field names may still be Optional or Result; these names are reserved in the type/callable/local namespaces, not field labels. A typed qualifier must match the scrutinee's exact normalized instance. Adjacent closing brackets (`>>`) in nested type arguments are accepted. The parser also splits a lexed `>=` into type closer and assignment only in type context, permitting `let x:Optional<Int>=Optional<Int>.None()`. Ordinary comparisons such as `a < b` and `a >= b` retain their usual meanings. Whitespace around generic punctuation is optional.

```xeo
import std.io
type CustomerId = distinct UInt64
fn lookup(id: CustomerId, present: Bool) -> Optional<CustomerId> {
    if present {
        return Optional<CustomerId>.Some(value: id)
    }
    return Optional<CustomerId>.None()
}
fn main() {
    let result: Result<Optional<CustomerId>, String> = Result<Optional<CustomerId>, String>.Ok(value: lookup(CustomerId(42), true))
    match result {
        Ok(found) => {
            match found {
                None => { io.println("not found") }
                Optional<CustomerId>.Some(id) => { io.println(unwrap(id)) }
            }
        }
        Err(message) => { io.println(message) }
    }
}
```

This exact documentation example built and executed successfully using the frozen 0.5 release compiler, producing 42 followed by newline. Its native static ELF was 8,640 bytes with SHA-256 `55895c4d68745619c21bb16c60ae2965f74ec297fc1f0d2c3bda0dac2ed00ae5`.

## Implemented type and value semantics

- `Optional<T>` represents explicitly absent or present values of one exact legal value type. Neither absence nor a failed result is represented by a null reference, sentinel numeric value, uninitialized payload or implicit type coercion.
- `Result<T,E>` represents one of two disjoint alternatives, carrying either a value of the exact success type or a value of the exact error type. Constructing one is not throwing an exception. Inspecting a result is a typed value operation.
- Instantiated types have unique structural identities determined by the built-in constructor and ordered exact type-argument identities, not their runtime shape. `Optional<CustomerId>` is distinct from `Optional<InvoiceId>`, and `Result<A,B>` from `Result<B,A>` unless the type arguments themselves normalize to the same identity. Built-in aliases such as Int/Int64 normalize according to 0.2 rules.
- No implicit promotion from T to Optional<T>, implicit unwrapping, coercion across instantiations, flattening, covariance or conversion between Result and Optional. Correct argument count and admissible argument types are checked at compile time. Every type argument must be a resolved supported value type; the return-only Unit is invalid even if its alternative is never selected (including `Optional<Unit>.None()`, `Result<Int,Unit>.Ok(value:1)`). Unsupported type declarations, raw pointers and unconstrained type arguments are rejected.
- Named construction validates exact payload initialization (including contextual checked integer literals under the earlier rules). Matching is exhaustive, exact, and arm-local: each legal variant occurs exactly once, payload binding preserves declared type, scrutinee evaluates once. Payload data cannot be inspected through an absent/wrong variant.
- Finite instantiated values are closed tagged aggregates with deterministic storage and initialized inactive words. Optional: tag None=0, Some=1; size one qword plus T. Result: tag Ok=0, Err=1; size one qword plus max(T,E). Each constructor zeroes the whole representation and writes its tag and active payload only; inactive words remain zero. All tags are private compiler state. Their layout must respect bounds for every nested argument, even if the corresponding alternative never occurs at runtime; recursion across user aggregates and instantiated values is rejected. Limits are eight total qwords per aggregate, 64 aggregate declarations/instantiations of nesting, parser syntax depth 128, and the existing 4,096-qword function frame cap. Seven nested Optional wrappers around a one-qword primitive occupy all eight qwords and are permitted; the eighth wrapper makes nine and is rejected even when constructed with None. The compiler resolves every explicit specialization as part of the same finite-layout dependency graph, including inactive variant paths. Prior compiler-private by-value argument/return ABI is retained: aggregate parameter pointers are copied into callee storage; returns copy through hidden caller destination, rdi, maximum five explicit arguments for an aggregate-returning function, six otherwise. Invalid internal tag states stop execution with native UD2/SIGILL before payload exposure; no source-expressible arbitrary tag cast. Whole value field access/mutation, equality, ordering, arithmetic, printing, numeric casts and unwrap are rejected. Match binders are immutable copies with lexical arm-local scope, so rebinding the original whole var does not mutate previously extracted payloads.
- A Result value does not yet cause automatic exception propagation or imply recovery from fatal traps. It carries a value selected by code; errors must be inspected explicitly where needed. Existing expression-statement and return checks remain in effect: discarding a non-Unit result as an expression statement is rejected, but assigning it to an unused local is not yet detected. There is no must-use or checked-result-consumption analysis in 0.5. No question-mark propagation, implicit default, external exceptions or automatic retry.

## Validation gates and evidence

1. Correct construction and exhaustive matching for both built-in instances; explicit success, absence and failure handling; exact payload types; direct literals with expected width; one-time scrutinee evaluation and scoped immutable payload binding.
2. Rejections: wrong generic arity, unknown/missing types, invalid payload initialization, missing/foreign/duplicate match arm, outside-scope payload, whole structural comparison or cast, cross-instantiation conversion, null, implicit unwrapping, unsupported generic declarations.
3. Nested finite layouts, mixed structures/enums/instances, copied arguments and caller-owned return values, whole-variable rebinding, recursive function return frames; same layout does not imply same type.
4. Boundaries and cycle checks include unconstructed alternatives and nested declarations; exact qword/depth limits and return-only Unit restriction apply to every explicit instance.
5. Native tests for invalid tag and inactive payload storage, and all existing kernel, numeric, aggregate and enum regression tests. Testing is not a general memory, ownership, or formal-verification proof.

Compiler-confirmed 0.5 suite: 36 Rust test functions passed (four new), including seven new compile-positive examples and 57 new negative programs, layout and parser depth boundaries, nested canonical aliases, recursive mixed aggregate function returns, nominal payloads including the maximum UInt64 error value, copy/rebind and exhaustive single-evaluation dispatch. Test-only emitted assembly mutated the inactive payload storage and invalid tag in an Optional to verify zero-initialization and SIGILL before user-visible output. The earlier enum tests cover the common lowered tagged representation. The frozen release example `examples/optional_result.xeo` built to an 8,656-byte native ELF (SHA-256 `1bb74f5ee9cb96625768c7639e18a80174b65e2c791a977b52962b9b82e1c99e`) and printed 42 and Ada. Independent release acceptance rebuilt the exact frozen source, reran the successful Rust suite and passed 145 CLI checks (27 baseline, 45 numeric, 21 struct, 25 enum/match and 27 Optional/Result). These outcomes validate the bounded subset, not generic ownership, all failure handling, or formal verification.

The later [0.6 generic-function extension](generic-functions.md) adds bounded user-defined function specialization; generic aggregate declarations remain unsupported.

The later [0.7 generic-aggregate extension](generic-aggregates.md) supersedes earlier limitations on user-defined generic struct/enum declarations only; inference, constraints, heap and ownership remain planned.
