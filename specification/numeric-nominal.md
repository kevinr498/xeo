# Phase 0.2 — checked integer widths and distinct nominal types

Implemented and tested in Xeo 0.2.0, an experimental single-file Linux x86-64 native console language. For the later finite struct extension and aggregate native calling convention, see [structs.md](structs.md); for algebraic enums and exhaustive match, see [enums-match.md](enums-match.md). The [0.1 bootstrap reference](bootstrap.md) documents the prior baseline. This document specifies the changes; unmentioned baseline grammar, CLI capabilities, and fail-closed seccomp profile remain unchanged. No formal proof, full ownership model or production readiness is implied.

## Implemented grammar delta

```ebnf
source       = [ "import" "std" "." "io" [ ";" ] ]
               { function | distinct_decl } EOF ;
distinct_decl = "type" IDENT "=" "distinct" primitive_type [ ";" ] ;
primitive_type = integer_type | "Bool" | "String" ;
integer_type = "Int" | "Int8" | "Int16" | "Int32" | "Int64"
              | "UInt8" | "UInt16" | "UInt32" | "UInt64" ;
value_type   = primitive_type | distinct_type_name ;
ret_type     = value_type | "Unit" ;
```

New keywords `type` and `distinct`; declarations at module scope, imports before declarations. Function/type resolution checks the closed source unit; distinct declarations resolve regardless of ordering, including forward use. Local value names occupy a separate namespace from callable names. Explicit type constructor `CustomerId(value)`, numeric conversion `Int8(value)`, and explicit nominal projection `unwrap(value)` are call-shaped expressions with exactly one argument; not arbitrary functions or dynamic casts. Built-in type and intrinsic names (including `unwrap`, `any` and `Any`) cannot be redeclared as functions or nominal declarations. A distinct type also cannot take the entry-point name `main`. Function and distinct type names cannot collide. No ordinary aliases (except built-in Int naming alias), nested nominal representations, Unit representation, cycles, generics, refinements, UUID/Decimal, structs, records or heap. Existing 0.1 grammar otherwise unchanged.

```xeo
import std.io
type CustomerId = distinct UInt64
type InvoiceId = distinct UInt64
type Active = distinct Bool
type CustomerName = distinct String
fn findCustomer(id: CustomerId) -> CustomerId {
    return id
}
fn main() {
    let id = CustomerId(18446744073709551615)
    let other = findCustomer(id)
    if id == other {
        io.println(unwrap(other))
    }
    let name = CustomerName("Ada")
    io.println(unwrap(name))
    let qty: UInt8 = 254
    let next = qty + 1
    io.println(next)
    let enabled = Active(true)
    io.println(unwrap(enabled))
}
```

This exact example was compiled and executed with the recovered 0.2 compiler during documentation validation. It printed, on four lines, `18446744073709551615`, `Ada`, `255`, `true`. The distinct identifiers have domain-specific type identity even though they share UInt64 representation.

## Numeric type rules

Every integer value has a known width and signedness. `Int` and `Int64` are the same built-in signed 64-bit type, an explicitly defined alias, not a coercion. All other widths and signs are distinct. Bool is not a numeric type. No numeric widening, narrowing, promotion or sign changes between already typed operands without explicit checked conversion; never reinterpret a machine bit pattern as a different language type.

| Types | Range |
|---|---|
| Int8 | −128..127 |
| UInt8 | 0..255 |
| Int16 | −32768..32767 |
| UInt16 | 0..65535 |
| Int32 | −2147483648..2147483647 |
| UInt32 | 0..4294967295 |
| Int / Int64 | −9223372036854775808..9223372036854775807 |
| UInt64 | 0..18446744073709551615 |

General signed width W has range [−2^(W−1), 2^(W−1)−1], unsigned [0, 2^W−1]. Store integer literals as adequately precise mathematical values until type formation: UInt64 max cannot be parsed as signed i64, and Int64 min magnitude is one more than Int64 max. Decimal token magnitude must fit UInt64; directly preceding minus creates a negative literal value before checking range. A mathematically negative literal cannot inhabit unsigned type; the spelling `-0` denotes mathematical zero and can form an unsigned literal. Parenthesized literal remains direct literal; unary negation of an arbitrary expression is separately typed.

### Direct literal formation vs conversion

A bare integer literal defaults to Int when no expected primitive integer width is available. A direct literal AST (including parentheses around it and the directly negated decimal token) can form an explicit contextual primitive integer width in annotation, return, call parameter, assignment, compound assignment, or same-type binary partner. This is formation of a previously untyped literal, not conversion of a typed value. For a primitive expected width and literal v in range, the value gets that exact expected type. Otherwise a literal defaults to Int unless the immediate constructor/conversion supplies another primitive target. No nominal construction is inferred. Non-literal expressions, including arbitrary arithmetic, are evaluated/type-checked normally, not opportunistically retyped to fit an expected width. Binary operand literal formation uses the known opposite primitive width when one operand nonliteral; both literal operands default to Int. Evaluation order is still left-to-right, regardless of type-resolution order.

These distinctions have been checked against the compiler:

```xeo
let a: UInt8 = 255       // direct literal formation
let b = a - 1           // 1 forms UInt8
let c = UInt16(a)       // deliberate checked conversion
let d = UInt8(1 + 2)    // Int argument, checked conversion of expression
let e = UInt8(1) + 2    // UInt8 arithmetic
let bad: UInt8 = 1 + 2  // invalid: binary expression Int, not a bare literal
let alsoBad: UInt16 = a // invalid: existing typed UInt8
let impossible: UInt8 = -1 // invalid literal range
let high: UInt64 = 18446744073709551615 // valid, not signed reinterpretation
```

Out-of-range direct literals are compilation diagnostics. Explicit numeric conversion of a direct literal also checks range at compile time. General expression conversions use the checked runtime path, not compile-time proof. Even a constant expression such as `UInt8(255) + 1` may compile and trap at runtime; a prototype does not claim constant-expression proofs. A bare UInt64 maximum literal without context cannot default to Int.

### Explicit checked conversion

For explicit numeric conversion `T(value)` from primitive integer type S to primitive integer T, interpret operand as its source mathematical value v. Conversion succeeds with the exact same mathematical value iff min(T) ≤ v ≤ max(T); otherwise checked failure. Same-type conversion preserves value. Bool/String/Unit and nominal types are not primitive numeric conversion sources. A nominal value must be explicitly unwrapped first, then converted if needed. Conversion is not bit reinterpretation.

| Source | Target | Required behavior |
|---|---|---|
| Int8 −128 | Int64 | −128 |
| Int8 −1 | UInt8 | reject/trap, not 255 |
| UInt8 255 | Int8 | reject/trap, not −1 |
| UInt8 255 | UInt64 | 255 |
| UInt64 max | Int64 | reject/trap, not −1 |
| Int64 max | UInt64 | 9223372036854775807 |
| Int64 min | UInt64 | reject/trap |
| Int64 255 | UInt8 | 255 |
| Int64 256 | UInt8 | reject/trap, not 0 |
| UInt64 0 | Int8 | 0 |

### Arithmetic and relational semantics

For same integer type T, calculate mathematical sum/difference/product, then require result in T. Unsigned subtraction with negative result fails, signed addition/subtraction overflow fails, multiplication cannot discard high bits. Divisor 0 fails; signed minimum divided by −1 fails at every width. The bootstrap's shared quotient/remainder rule also traps minimum % −1. Signed quotient truncates toward zero; signed remainder has dividend sign (or zero). Unsigned quotient and remainder are nonnegative; unsigned relational ordering compares mathematical values, never signed machine flag interpretation. Equality compatible only same integer or Bool type, or same comparable distinct type. Compound assignment uses same checked arithmetic and type compatibility rules and preserves declared destination type. Boolean conditions strict Bool, with no truthiness.

Unary negation applied to an already typed primitive unsigned expression is rejected, not wrapped, even when the value is 0; direct literal spelling `-0` is a separate case and forms mathematical zero. signed negation of already typed minimum traps (direct minimum literal formation is separate). Terminal runtime status 70 for checked arithmetic/conversion failure, not a typed catchable exception. A failed operation cannot silently continue to following user statement. Existing short-circuit boolean operators avoid evaluating untaken branch effects. Checked arithmetic remains enforced for compound assignments, nested calls and varying types, even if optimizations added later.

## Distinct nominal identity

A declaration introduces identity separate from underlying scalar storage. Two independently named distinct declarations with identical representation are incompatible, for example CustomerId and InvoiceId. Type equality follows declaration identity, not textual similarity, field names or base representation. Closed source unit can identify each declaration by unique resolved name and representation. Future modules/packages must use fully qualified versioned declaration identity and stable cross-unit linkage; not implicit in this milestone.

Constructor `CustomerId(value)` produces a CustomerId only if its input has exact underlying primitive type; direct integer literal formation under representation type is allowed and range-checked. Explicit `unwrap(id)` projects to the declared base type. This does not automatically convert to another nominal or bypass validation; programmer may deliberately extract then construct another *exactly typed* representation using explicit operation. No inferred nominal constructor, implicit assignment, raw-base argument to nominal parameter, nominal arithmetic, ordered comparison, numeric conversion or ordinary printing. Same-type equality/inequality permitted when representation is integer or Bool; String equality and String-represented nominal equality unsupported. `io.println(unwrap(name))` valid because underlying String is printable; nominal directly not printable. Nominal Bool must be unwrapped for condition; logical operations require primitive Bool. Distinct type not proof of semantic validity, UUID/tenant relationship or authorization; no implicit Secret/Untrusted/refinement behavior.

No user-visible structural aggregate types in 0.2. Nominal constructors and extraction can lower to same canonical native storage without dynamic tagging because static check establishes identity. Representation equivalence is not type equivalence. Canonical 64-bit ABI integer slots: signed values sign-extended and unsigned values zero-extended into qword; full-width UInt64 may set high bit. Codegen must not treat it as signed. No arbitrary unsafe cast or untyped memory. Type system can be statically exact even while representation unchanged.

## Required validation gates

1. Signed and unsigned min/max at each width, literal overflow at every width, especially Int64 min and UInt64 max. No hidden signed parse for high unsigned.
2. Exact-type positive calls/returns/bindings, mismatch widths/sign/Bool, explicit conversion, narrowing/widening/sign. Runtime conversion failure status distinct from success and no following statement; direct literal range failure compile-time.
3. Arithmetic boundaries with valid controls, checked addition/subtraction/multiplication/division/remainder, negation, unsigned ordering high bit, compound assignment. Division by zero and signed minimum divided by −1. Printed numeric max/min; call stack and local shadowing preserve canonical values.
4. Same nominal identity acceptance; different nominal types, raw base mixing, constructor/unwrap mismatch, duplicate/reserved declaration and invalid base; identity across variables, function args/returns and equality. Bool/String nominal cases, unsupported ordered comparison and print.
5. Non-Unit ignored results rejected; no fallback unsafe cast/implicit promotion. Existing no-ambient-native-authority, seccomp startup fail closed and prohibited syscall regressions still pass.
6. Actual CLI outputs, native ELF and measured size/hash, deterministic rebuild, test counts/evidence and unsupported features. Do not claim formal verifier or ownership proof merely because widths and nominal identity exist.

## Validation recorded at compiler freeze

The compiler implementer reports a green Rust suite of 19 individual test functions, including 32 negative compiler cases, 5,380 accepted arithmetic/comparison oracle outcomes and 57 arithmetic traps. Native dynamic-conversion tests exercise all 64 ordered source/target width pairs: 420 in-range cases and 190 trapped cases. The suite retains previous kernel SIGSYS and fail-closed startup tests. Counts are individual test functions or generated case outcomes, **not** 19 independent security audits or 6,000 separate Rust test functions. The independent release validation rebuilt the frozen source and passed 27 original CLI cases and 45 new CLI cases; its detailed acceptance report is separate evidence.

Documentation validation also independently compiled and executed the exact example above and checked nine literal/alias/negation examples, including `let bad: UInt8 = 1 + 2` rejection. These checks verify described behavior, not mathematical soundness of the compiler, all possible integer values, ownership safety or performance superiority.
