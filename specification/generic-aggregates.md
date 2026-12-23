# Phase 0.7 — finite user-defined generic aggregate types

Implemented and tested in Xeo 0.7.0, experimental single-file Linux x86-64 compiler. Extends [0.3 finite structs](structs.md), [0.4 enum/match](enums-match.md), [0.5 Optional/Result](optional-result.md) and [0.6 explicit generic functions](generic-functions.md) with bounded user-defined generic structs and enums. Independently compiled fixed-layout concrete values, not heap-backed generic containers, generic traits/constraints, ownership or universally verified templates. Unmentioned baseline semantics and fail-closed console seccomp profile unchanged.

## Implemented grammar

```ebnf
generic_struct = "struct" IDENT "<" type_parameters ">" "{" field_decl { field_decl } "}" [ ";" ] ;
generic_enum = "enum" IDENT "<" type_parameters ">" "{" variant_decl { variant_decl } "}" [ ";" ] ;
type_parameters = IDENT { "," IDENT } ;
generic_type = IDENT "<" type_ref { "," type_ref } ">" ;
struct_construct = IDENT ":" ":" "<" type_ref { "," type_ref } ">" "(" field_init { "," field_init } [ "," ] ")" ;
enum_construct = IDENT ":" ":" "<" type_ref { "," type_ref } ">" "." IDENT "(" [ field_init { "," field_init } [ "," ] ] ")" ;
match_arm = [ enum_type_name "." | generic_type "." | in_scope_type_parameter "." ] variant_name [ "(" [ binders ] ")" ] "=>" block ;
```
One through four unique declared parameters/explicit type arguments, comma separated, no trailing generic-list comma. Type references use `Box<Int>`, constructors require `Box::<Int>(value:42)` or `Choice::<Int,String>.Value(value:42)` / `.Empty()`. Existing Optional/Result syntax (`Optional<T>.Some(...)`) retained; their turbofish constructors deliberately rejected. User generic match qualifiers use `Choice<Int,String>.Value(v)`, or bare `Value(v)`. Ordinary function calls retain turbofish positional values; parser distinguishes named fields or dot-qualified variants from positional/empty function-call argument list. Type containing nested `>>` closes normally, and type-context `>=` splits into close and assignment; comparisons unaffected. Named field/variant payload initialization, declaration list separators, trailing initializer and binder commas and statement-only exhaustive match rules retain 0.3–0.5 semantics. No inference or unconcretized constructor value, generic bounds, variadic type arguments or generic methods.

```xeo
import std.io
struct Box<T> { value: T }
enum Choice<T,E> { Empty Value(value: T) Error(error: E) }
fn wrap<T>(value: T) -> Box<T> { return Box::<T>(value: value) }
fn main() {
    let result: Choice<Box<Int64>,String> = Choice::<Box<Int>,String>.Value(value: wrap::<Int>(42))
    match result {
        Empty => { io.println("empty") }
        Choice<Box<Int>,String>.Value(box) => { io.println(box.value) }
        Error(message) => { io.println(message) }
    }
}
```
Expected output 42 newline.

## Identity and substitution

A generic struct or enum declaration introduces a template with distinct ordered type parameters, not a concrete inhabitant until instantiated. Reject duplicate/conflicting type names or function names; generic declaration and parameter names follow 0.6 reserved/intrinsic/global type/function-name restrictions (including `_` for parameters). Every explicit instantiation supplies the exact argument count and resolves concrete legal primitives, primitive-backed distinct types, finite nongeneric/generic aggregates and finite built-in Optional/Result; Unit is prohibited. Scoped type parameters resolve by substitution inside field types, all enum payloads, nested user and built-in instances, generic function signatures/bodies, constructor qualifiers, local annotations and match qualifiers. Ordinary value names/field labels are not substituted. T as constructor remains unsupported. No primitive or nominal representation conversion, type erasure, dynamic any, variance or inference is introduced.

Concrete identity consists of the source type declaration and ordered exact canonical argument tuple; Int64 aliases normalize to Int recursively. `Box<Int64>` and `Box<Int>` are one instance; `Box<U>` and `Box<V>` remain incompatible if U/V are different exact nominal types even with same backing/layout. Two distinct generic declarations with same fields are incompatible. This identity includes phantom arguments (not used physically), so `Tag<Int>` is distinct from `Tag<Bool>` even if both only contain a Bool field. Every argument must still resolve to a legal type and every generated concrete layout be valid even when phantom or under an inactive branch (unknown types, Unit, oversized Optional/Eight, malformed concrete nested aggregate fail).

## Deterministic bounded specialization

Compiler gathers concrete parameterized type references from ordinary declaration fields/payloads and nongeneric function signatures/bodies, then expands requested concrete generic function and aggregate jobs in a shared deterministic queue. Each canonical key is scheduled once and cloned into a fully concrete declaration, recursively substituting all field/payload types and rewriting typed constructor references. It traverses all branches regardless of runtime reachability. Generic templates removed from legal concrete type namespace; bare unparameterized user aggregate type invalid. All generated concrete declarations and concrete functions pass normal static checks before typed IR/native lowering. Each source template requires at least one generated concrete instance (unused template rejected); this is not universal proof for all possible type arguments. No runtime type dictionary or dynamic representation dispatch.

Separate limits per source: 128 concrete user generic aggregate instances; 128 concrete function instances; 512 built-in Optional/Result instances. Shared 32 first-discovery expansion levels for newly scheduled generic function/aggregate keys (existing scheduled keys deduplicate), 2,048-character maximum concrete specialization key, max four args/params. Prior parser/source limits unchanged. Expanding recursive instantiation chains through Optional or Result fail compiler bounds even before layout. Direct and mixed cycles between actual stored fields or all enum payloads fail finite-layout analysis including unselected alternatives. A phantom type argument may mention a type without creating a storage dependency: `struct Marker<T>{flag:Bool} struct A{marker:Marker<A>}` is legal because T is not a field. No recursion in the physical layout; every actual substituted field/payload edge is analyzed. No runtime recursion/termination proof.

## Concrete layout and native ABI

Ordinary finite struct and enum representation remains in force. Struct must be nonempty, initialize every declared field exactly once, evaluate initialization expressions left to right as written while storing declaration order. Enums one–64 variants; one private declaration-ordinal tag qword plus max flattened payload; total no more than eight qwords including tag. All aggregate instances and ordinary declarations limited to eight qwords and computed mixed physical layout depth64 (64 one-qword layers valid, 65 rejected), and 4,096-qword function frame including local and temporary storage. Constructor initializes tagged storage fully, inactive payload words zero; invalid internal tag causes UD2/SIGILL before any user arm. Every match requires exhaustive unique variant coverage and exact qualified scrutinee identity; immutable positional payload binders preserve static types; scrutinee once; no unguarded payload read. Struct field reads typed, whole-value var rebinding/copy allowed; field writes and whole aggregate comparisons/printing/unsafe casts remain unsupported. Copy into callee from internal caller aggregate addresses; copy result into caller-owned hidden rdi destination, five explicit args max for aggregate results/six otherwise. No source-visible memory address, heap/borrow/ownership model, typed exception, proof or new capability.

## Validation evidence
- Exact alias and phantom identity, multiple ordered arguments, generic functions and nested user/built-in instances, explicit constructors and qualified match patterns, parser-comparison separation.
- Reject bad arity/names, unknown/Unit/oversized arguments and malformed templates, unused templates, wrong fields/payloads or nominal identity, invalid dead-branch requests and wrong match qualifiers.
- Physical cycle rejection through generic/ordinary/built-in paths and unselected payloads, valid phantom non-storage edge, eight-qword and exact 64/65 layout depth, 128/129 aggregate-instance, 32 expansion and 2,048 key boundaries.
- Native field evaluation order, copied arguments/results/rebinding, nested recursive function frames and UInt64 max, dirty inactive payload zeroing and test-only emitted-assembly invalid tag SIGILL/no user output.

46 Rust test functions passed (five new), including tests above and prior baselines. Independent CLI suite passed all 229 cases (44 new generic aggregate checks). Release `examples/generic_aggregates.xeo` built as 8,656-byte native ELF printing `42` and `Ada`, SHA-256 `acd1d0914f0494e9fd9a7baf276829d67802e6df8aa3c282540ae7944c59183a`. These tests validate bounded native subset, not universally checked generics, ownership proof or production security.
