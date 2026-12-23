# Phase 0.4 — algebraic enum values and exhaustive matching

Implemented in Xeo 0.4.0, the experimental single-file Linux x86-64 compiler. The later [0.5 Optional/Result built-ins](optional-result.md) reuse this finite sum representation. This increment extends the [0.1 native console baseline](bootstrap.md), [0.2 checked numeric/nominal types](numeric-nominal.md), and [0.3 finite typed value structures](structs.md). It is a deliberately limited, nonrecursive, statically checked sum-type increment, not the full pattern-matching, ownership or formal-verification design. Unmentioned baseline grammar, CLI and fail-closed seccomp profile remain unchanged. No implicit untyped dynamic value, exposed union pointer, arbitrary tag conversion or general memory safety proof.

## Implemented grammar and nominal identity

An enum declaration introduces one fresh named type. Its variants have unique constructor identities within that enum; their names, ordered payload shapes, and arm bindings are resolved statically. A unit variant carries no payload. Payload variants declare ordered named fields, each with its static type. Distinct enum declarations remain different types even when variant names, declaration ordinals and storage overlap. A constructor produces the enclosing enum's exact type, never an unrestricted record or implicit integer tag.

Grammar delta (statically valid forms):

```ebnf
source         = [ "import" "std" "." "io" [ ";" ] ]
                 { function | distinct_decl | struct_decl | enum_decl } EOF ;
enum_decl      = "enum" IDENT "{" variant_decl { variant_decl } "}" [ ";" ] ;
variant_decl   = IDENT [ "(" [ payload_decl { "," payload_decl } [ "," ] ] ")" ]
                 [ "," ] [ ";" ] ;
payload_decl   = IDENT ":" value_type ;
value_type     = primitive_type | distinct_type_name | struct_type_name | enum_type_name ;
enum_construct = enum_type_name "." variant_name "("
                 [ field_init { "," field_init } [ "," ] ] ")" ;
field_init     = IDENT ":" expression ;
match_stmt     = "match" expression "{" match_arm { match_arm } "}" ;
match_arm      = [ enum_type_name "." ] variant_name
                 [ "(" [ binder { "," binder } [ "," ] ] ")" ]
                 "=>" block [ "," ] [ ";" ] ;
binder         = IDENT | "_" ;
```

Add `enum_construct` to primary expressions and `match_stmt` to statements. New keywords `enum` and `match`, plus `=>` punctuation. The declaration and match-arm lists are whitespace-separated (newlines are whitespace); optional comma and/or semicolon separators including trailing separators. Payload declaration fields, named constructor entries, and arm bindings require commas between elements, with trailing comma permitted. Unit declarations may omit parentheses or use empty parentheses. Constructor expressions always require explicit qualification and parentheses, including unit variants: `PaymentStatus.Pending()`. A payload constructor uses named fields, not ordinary positional arguments; every named field occurs exactly once, order arbitrary. All initializer expressions are evaluated left-to-right as written; layout remains declaration order. Payload binders in match arms are positional, in **declaration order**, even when constructor initialization used different order. A unit pattern may be bare or have empty parentheses. Match arm qualifier optional, but if present it must name the actual scrutinee's enum. The parser can recognize some invalid forms syntactically before semantic type rejection.

```xeo
import std.io
enum PaymentStatus {
    Pending
    Approved(amount: UInt64)
    Declined(reason: String)
}
fn statusText(status: PaymentStatus) -> String {
    match status {
        Pending => { return "pending" }
        PaymentStatus.Approved(amount) => {
            io.println(amount)
            return "approved"
        }
        PaymentStatus.Declined(reason) => { return reason }
    }
}
fn main() {
    let status = PaymentStatus.Approved(amount: 42)
    io.println(statusText(status))
}
```

This exact example was compiled and executed on the 0.4 compiler before workspace recovery, producing `42` then `approved`. It uses only status labels and generic invented data.

Enum type declarations resolve in the closed source unit regardless of declaration order. The compiler rejects empty enums, duplicate variants or variant named `_` (reserved for payload discard), duplicate payload field names, invalid enum/variant reference, wrong payload arity/type, invalid conversions, unknown/missing/duplicate named fields, bare ordinal integer or implicit construction. Enum type names cannot conflict with another struct, nominal type or function, or primitive/builtin names, `main` and `io` (the console qualifier). Same variant names in separate enum declarations are allowed and resolved by exact enum identity. No same-shaped conversion between different enum types. Ordinary primitive-backed nominal `distinct` constructor/conversion/unwrap rules remain unchanged; they do not apply to enum values as base scalars. Distinct declarations still cannot use aggregate types as their representation.

## Finite value representation and checked boundaries

The closed tagged sum uses one discriminant qword plus enough qwords for the largest variant's flattened payload. Discriminant is a deterministic zero-based declaration ordinal; it is private compiler state, not user-settable. All variants have one known enum layout size independent of active payload. Every constructor initializes the entire fixed-size value to zero, then writes the tag and active fields; inactive payload storage remains deterministic zero rather than stale or uninitialized data. No tag forging through ordinary source, unchecked pointer cast or numeric reinterpretation. No inactive payload read or tag accessor in source.

Payload fields may be supported primitives, exact primitive-backed nominal values, finite structs or finite enums. Unit variants have no payload fields; `Unit` is not a legal field type. Layout resolution checks the dependency graph of every struct field and every enum payload, including variants that are never constructed. Recursive/cyclic layouts (direct enum recursion, mutual enum recursion, struct-enum recursion) invalid. No untyped union or self-referential pointer payload.

Limits: one through 64 variants; at most eight total flattened qwords per enum including the discriminant (maximum seven payload qwords in the largest variant); at most 64 nested mixed struct/enum declarations, checked independently of source resolution order. Every primitive or primitive-backed distinct field occupies one qword; aggregate payload field occupies its recursively flattened size. Structs maintain their eight-qword limit. A function retains the 0.3 frame limit of 4,096 preallocated qwords including parameters/locals (including match payload bindings), aggregate expression temporaries and a saved hidden return destination pointer when needed. This is not a bound on native recursion depth or runtime stack usage.

Enum values are copy-value aggregates: they work as exact struct fields, enum payload fields, locals, var rebinding, parameters and return values. Copying a complete tagged value preserves active fields and its tag without exposing internal addresses. The prior compiler-private native aggregate convention is retained: aggregate argument pointers are internal caller storage addresses, immediately copied into callee frame; aggregate results copy to caller-owned return storage before returning. An aggregate return consumes the rdi hidden result register (five explicit parameters maximum; six maximum otherwise). Callee stack addresses cannot be returned as source values. Match payloads are copied to independent arm-local storage before user body execution, so rebinding the original enum in that arm does not alter extracted fields or earlier copies. Static String remains a read-only process-lifetime representation. No general heap/GC, references, ownership borrowing, tag/payload mutation or arbitrary native union.

Whole enum equality, ordering, printing, field access, field assignment, arithmetic, numeric casts and unwrap are rejected. No bytewise comparison, unsafe tag conversion or implicit representation projection. Match extracts a value of its exact declared payload type; normal 0.2/0.3 operations apply to that value, including applicable equality or field access on an extracted primitive or structure. A nested enum payload requires a separate match.

### Invalid tag behavior

The compiler privately emits tag-only comparisons for each legal exhaustive arm. It reads no payload before a matching tag comparison succeeds. If no tag matches (internal representation corruption, not a source-expressible value), native code stops with `ud2` (SIGILL on Linux x86-64), before selecting or executing any arm or following code; not a typed exception. A dedicated trusted test harness, not user language, mutated emitted assembly to corrupt a tag and confirmed SIGILL and no output. A separate trusted dirty-stack test prefilled the actual payload slots, then checked that a unit constructor zeroed them before dispatch. These tests verify specific internal defenses, not that all impossible machine states or compiler corruption are handled or a proof of general memory safety.

## Exhaustive match as control flow

A match is a **statement**, not an expression. Its scrutinee must have an enum type; expression evaluated exactly once. Semantic analysis validates all arms even if some constructor is statically obvious. Every declared variant must have exactly one arm matched by that enum's resolved variant identity. Missing variant, duplicate arm, unknown variant or foreign qualifier is compile-time error. Arm order may differ from declaration order without changing selected body. No wildcard/default arm or fall-through.

A unit pattern binds nothing. A payload pattern requires exactly one positional binder or discard marker per declaration field. A binder is immutable and has the exact declared payload type. Multiple `_` markers may discard multiple distinct payload fields; no value is bound for an underscore. Other identifier names must be unique within the arm; each binder shares the arm body lexical scope and cannot be redeclared in that immediate scope (ordinary nested lexical shadowing still follows baseline rules). A payload binder is unavailable outside its corresponding arm, including in another variant arm. No aliases, nested destructuring, guard conditions, OR patterns, literal patterns or inferred catch-all.

Dispatch evaluates the enum expression once, retains its backing aggregate for legal tag comparison, copies active payload bindings, then enters exactly the selected block. Scrutinee effects happen once, not each time a candidate variant is compared; selected arm only executes. No fall-through to another arm. A complete match guarantees a return only if every arm guarantees return under the existing conservative control-flow analysis. If any arm can fall through, enclosing non-Unit function needs a later guaranteed return, and post-match statements remain reachable. Unreachable statement following an all-returning match is diagnosed. No implicit return from arm expression; use explicit blocks and return where needed. Loops remain conservatively analyzed; no termination proof, exhaustive proof over arbitrary refinements or general pattern matrix.

## Selected diagnostic families

- `NAME-006`: reserved/conflicting enum type name.
- `TYPE-014`: invalid enum declaration count/duplicate/reserved variant, unknown variant or invalid constructor/initializer.
- `TYPE-011`: cyclic/mixed recursive, oversized/deep aggregate layout, duplicate payload field, Unit field.
- `TYPE-001`: unresolved payload type.
- `TYPE-004`: incompatible field/argument/return/assignment enum or payload type.
- `TYPE-002`: literal outside payload's expected width.
- `TYPE-015`: nonenum match scrutinee, unknown/foreign/duplicate/nonexhaustive arms, wrong payload binder count, wildcard arm.
- `NAME-003` / `NAME-004`: duplicate pattern binder or out-of-scope identifier.
- `TYPE-005`: assignment to immutable payload binder.
- `TYPE-006` / `FLOW-001`: non-Unit return completeness and statement unreachable after guaranteed return.
- `TYPE-013` / `TYPE-009`: direct enum field access and enum equality rejection.
- `TYPE-003` / `TYPE-010`: whole enum print/unsupported aggregate ABI count, numeric conversion or unwrap rejection.
- `TYPE-007`: aggregate locals/frame limit.
- `PAR-001`: unsupported/malformed patterns, match expression forms, or syntax.

## Validation gates and evidence

1. Unit/payload construction, exact identity, typed widths and named field order; unknown/duplicate/foreign variant, missing/wrong initialization and invalid nominal/width/cast rejection.
2. Exhaustive unique match arms, pattern count and scope, immutable bindings, discard marker, nested enum match, selected arm, single-evaluation scrutinee, all-returning and partial-return control flow, unreachable code.
3. Finite mixed aggregate layout and variant count/nesting/frame limits, maximum legal 64 variants and seven-qword active payload. No hidden recursive through unused variant.
4. Native copied enum/struct values through local, whole var rebinding, call/return, hidden aggregate result and recursive function frames, including nested payload and static String/UInt64 max. Match binding retains old payload even when scrutinee rebound.
5. Internal tag mutation and dirty-stack payload tests are trusted test-only emitted-assembly harnesses. No source language escape hatch. Existing 0.1–0.3 native/kernel/static/CLI regressions retained. No arbitrary test-only proof claim.

The compiler team passed 32 Rust test functions (seven new) in the final restored build, including 50 new negative enum/match cases, mixed layout and variant limits, native nested/recursive value ABI, exact evaluation order, one-time match evaluation, corrupted tag SIGILL, dirty inactive storage zeroing and the 64-variant/max-payload boundary. Documentation validation before workspace recovery independently executed the exact example above, a nested struct/enum payload copy/rebind test (including UInt64 max and multiple discard binders), and a direct side-effecting scrutinee function called exactly once. The frozen release example `examples/enum.xeo` built into an 8,656-byte native Linux x86-64 ELF with SHA-256 `be47042ef1ad9fbd398e1a011aa6d579cea31c99cc37f60dfc7b51f466c17c09`, printing the expected `42` and `Ada`. The independent validator rebuilt the exact restored source, reran the successful Rust suite and passed all 118 CLI checks: 27 baseline, 45 numeric, 21 struct and 25 enum/match cases. Detailed independent evidence is recorded separately; none of these tests establishes a complete algebraic type system, general ownership safety or formal verification.

The later [0.7 generic-aggregate extension](generic-aggregates.md) supersedes earlier limitations on user-defined generic struct/enum declarations only; inference, constraints, heap and ownership remain planned.
