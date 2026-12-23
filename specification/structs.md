# Phase 0.3 — statically typed structures

Implemented and tested in Xeo 0.3.0, the experimental single-file Linux x86-64 compiler. The later [0.4 enum and match extension](enums-match.md) expands this finite aggregate subset. This increment builds on the [0.1 native console baseline](bootstrap.md) and [0.2 checked numeric/nominal types](numeric-nominal.md). It adds a finite, value-only aggregate subset. Unmentioned baseline grammar, CLI and fail-closed seccomp profile remain unchanged. No full ownership/borrow model, heap safety proof, formal verification or production ABI claim.

## Implemented declaration, construction and access grammar

A structure defines a fresh, named static type with a finite, ordered set of named and statically typed fields. It is not an unrestricted dynamic record. A field can hold an implemented primitive, a compatible distinct nominal value, or another implemented structure. The accepted grammar delta is:

```ebnf
source       = [ "import" "std" "." "io" [ ";" ] ]
               { function | distinct_decl | struct_decl } EOF ;
struct_decl  = "struct" IDENT "{" field_decl { field_decl } "}" [ ";" ] ;
field_decl   = IDENT ":" value_type [ "," ] [ ";" ] ;
value_type   = primitive_type | distinct_type_name | struct_type_name ;
construct    = struct_type_name "(" field_init { "," field_init } [ "," ] ")" ;
field_init   = IDENT ":" expression ;
postfix      = primary { "." IDENT } ;
```

The grammar describes statically valid structures. The parser accepts an empty declaration syntactically but semantic analysis rejects it. Struct type/name resolution is independent of source declaration order. Add `construct` to primary forms and permit postfix field chains after arbitrary compatible aggregate expressions; normal call, arithmetic and unary precedence remains the 0.2 subset. `io.println(...)` remains a qualified intrinsic call, not a method. Constructor field labels are named arguments only for struct construction, not general named function parameters. The extra reserved keyword is `struct`. Declaration fields are whitespace-separated (newline is whitespace), with optional comma and/or semicolon separators, and may have trailing separators. Named initializers require commas between entries and allow a trailing comma.

```xeo
import std.io
type CustomerId = distinct UInt64
struct Address {
    zip: UInt32
    city: String
}
struct Customer {
    id: CustomerId
    name: String
    active: Bool
    address: Address
}
fn identity(customer: Customer) -> Customer {
    return customer
}
fn main() {
    let customer = Customer(
        name: "Ada",
        id: CustomerId(42),
        active: true,
        address: Address(zip: 12345, city: "Exampleville")
    )
    let returned = identity(customer)
    io.println(unwrap(returned.id))
    io.println(returned.address.city)
}
```

The compiler validates each constructor field against its declaration; missing, extra/unknown or duplicate fields are rejected. Every required field initializes exactly once before a value exists; no unset memory, defaults or partial construction. Named fields resolve statically to declared offsets. Initializer names may be in any order; expressions evaluate left-to-right as written, and native layout remains declaration order. No silent side-effect reordering. Constructors require named fields, not positional arguments, and no anonymous dynamic record or implicit structural conversion. This exact example was compiled and executed with a 0.3 compiler and printed `42` and `Exampleville` on separate lines.

Direct integer literal formation follows 0.2 rules when a primitive field's type is expected; a typed expression cannot be silently narrowed, widened or converted to different signedness. A nominal field requires its explicitly constructed nominal value, not a raw representation or another nominal declaration. A nested aggregate requires the exact declared structure identity, not another same-shaped structure. Unknown field paths and nonaggregate member access are compile errors. Return type/argument/assignment checks enforce exact structure identity.

## Static type identity and finite layout

Each struct declaration establishes a fresh identity scoped to the closed source unit. Two declarations with same ordered fields/types are not interchangeable and no conversion between structures is implemented. Structural representation may coincide; type equality does not. Field names are unique within each declaration. Compiler supports forward type references via complete declaration resolution and dependency ordering; cycles are rejected even when indirect. No recursive or self-referential value layout or zero-sized/empty structs. Distinct nominal representations are still primitive-only (a struct cannot become a nominal base in this increment). Reject invalid Unit field, unknown type, duplicate field/type declaration, conflicting type/function names or namespace collision under exact release rules.

Layout must be finite and deterministic; check field offsets, total size, alignment, ABI/caller workspace bounds and overflow before code generation. A value contains at most eight flattened qwords (64 bytes) per nonempty aggregate and at most 64 nested structure declarations (counting the root). Nesting is checked independently of declaration resolution order. Each implemented primitive/nominal field occupies one qword; each struct field occupies its recursively flattened qword count, with fields laid out consecutively in declaration order and no padding. Integer semantic widths do not imply packed narrow representation. A function frame has a budget of at most 4,096 preallocated qwords including declared parameters/locals, aggregate temporaries and any saved hidden return-destination pointer; excess is rejected before code generation. This is not a bound on total evaluation stack use or recursion depth. Fields cannot refer to mutable runtime objects by raw pointer. Immutable static String representations may be copied safely if backed by compiler-managed read-only storage with process lifetime; not a general heap/string ownership implementation. Do not expose layout addresses, unchecked dereference, arbitrary casts or native FFI.

## Copy/value semantics and lifetime

Construction produces a fully initialized independent value. Assignment/binding/argument/return follow copy-value semantics for the admitted primitive, nominal and nested aggregate fields. Copying preserves every flattened field. Static String descriptors point to read-only process-lifetime data, not to an expired stack allocation. A var can be rebound to another complete value of its exact declared type. Rebinding one local does not mutate any earlier copy or source. Evaluating separate constructor calls or function returns preserves each result in its own planned stack temporary. Field copying is an observed language property of this subset, not formal verification of arbitrary pointer aliasing.

The implementation uses caller-owned pinned stack return storage and an internal hidden return destination pointer as part of the private native convention: the callee immediately copies aggregate arguments into its own frame and copies the completed aggregate to caller storage before returning. The return destination consumes rdi, one of six integer argument registers (max five explicit arguments for aggregate-returning functions, max six otherwise). Each aggregate parameter itself occupies one register carrying an internal caller-storage address, separate from the callee copy of its full flattened payload. Returned aggregate values are copied into caller storage rather than returning an address into an expired callee frame. Function calls, constructors and returns reserve their temporary qwords at compile time; loop iterations reuse their activation’s expression-site storage. Call arguments remain evaluated left-to-right. Such internal pointers are trusted compiler mechanism, not values expressible in Xeo. Nested and recursive *function calls* with finite aggregate types allocate separate activation frames and return destinations; recursion resource limits and stack exhaustion remain separate from value correctness. Do not claim stable public C ABI, memory safety proof, borrow checking, heap/GC, dynamic collections, aggregate reference sharing, lifetime inference or region proofs. Native trusted aggregate copying and layout arithmetic require actual negative/differential tests.

### Field access and assignment

Read access to a field must produce exactly the field's static type; chained access checks each intermediate aggregate and does not grant address authority. Reading a nested struct yields an independent value or compiler-proven equivalent under observable value semantics; field extraction must not escape stack. Field mutation is not implemented in 0.3; every field assignment (including compound assignment) is rejected even for a var root. Whole-variable rebinding for var is distinct from mutation of a field. Future safe target semantics for mutable aggregates require `var` or future exclusive mutable reference; nested mutation checks root mutability, path validity and exact leaf type. `let` must be immutable including its reachable by-value fields. A field write RHS should be evaluated under exact expected type with direct literal formation; no type widening. Compound assignment requires applicable checked arithmetic at leaf type. In 0.3 rebuild a whole value using its explicit named constructor, then assign that value to a compatible var if needed.

Equality, ordering, arithmetic and printing a whole structure are rejected. No `unwrap(structValue)`; unwrap is for a distinct nominal value only. Extracted integer/Bool and distinct integer/Bool fields can participate in equality under 0.2 rules; extracted primitive integers participate in normal checked arithmetic and order. Extracted primitive values print normally using `std.io` authority; unwrap a distinct field before printing. String equality remains unsupported. No bytewise structural equality. No implicit destructuring/pattern matching, field references, anonymous records, method calls, traits or reflection.

## Acceptance and negative test gates

1. Construct a structure with primitive, nominal and nested fields; read each field, including chained fields and eligible prints, verify exact output.
2. Compiler rejects unknown/missing/duplicate/extra fields, wrong field type/sign/width, implicit nominal mixing, incompatible same-shaped structs, nonaggregate member access, malformed initializer and invalid recursive layout (direct and mutual). Include forward references.
3. Exercise literal formation at primitive field widths and checked explicit conversion at field site. Test UInt64 max, Int8 min and out-of-range field literals; typed Int expression cannot be silently converted to UInt8. Reject uninitialized fields.
4. Copy aggregate into independent locals; pass and return aggregates of multiple fields plus scalar parameters, nested structs, repeated calls and calls nested inside another field initializer. Return after the callee exits, then call another function or overwrite unrelated stack storage and verify earlier returned fields remain correct. Recursive functions returning finite aggregates preserve distinct copies and have actual native acceptance cases. High argument count and maximum layout bounds enforce documented diagnostic limits.
5. Validate constructor expression evaluation order with observable calls, especially if initializers listed out of declaration order. Validate value isolation under whole-variable reassignment; test field mutation rejection. Reject writes to immutable root, mismatched leaf and unsupported field assignment.
6. Existing static type, native ELF, runtime checked arithmetic, manifest refusal, fail-closed seccomp startup and restricted syscall regressions remain green. Inspect actual emitted code/behavior; tests of happy path AST alone insufficient.
7. Benchmark/measure actual executable only; no performance superiority, memory safety or verification claim from existence of copied values. Retain exact implemented limits, grammar and negative test evidence and preserve unsupported feature matrix.

### Selected diagnostics

- `NAME-006`: duplicate/reserved structure name or conflict with another declared type/function.
- `TYPE-011`: cyclic/too deeply nested, empty, duplicate-field, invalid Unit field or oversized finite layout.
- `TYPE-012`: named initializer errors including positional struct construction, missing fields or unknown/duplicate field initialization.
- `TYPE-013`: unknown field or accessing a field on a nonstruct.
- `TYPE-004`: incompatible field/argument/return/assignment type, including same-shaped different struct names and different nominal identifiers.
- `TYPE-003`: unsupported aggregate-return parameter count or whole-structure print.
- `TYPE-007`: local/frame qword limit exceeded.
- `PAR-003`: assignment destination is not a whole variable, including field assignments.

### Freeze validation

The compiler team's frozen 0.3 test run passed 25 Rust test functions (six new in this increment). The new suite includes 34 negative compile cases plus layout/frame-limit cases, source-order initializer and argument evaluation, nested and recursive finite aggregate return values, independent copies/rebinding, and five/six-argument native convention boundaries. Existing 0.2 arithmetic/conversion cases and Linux kernel denial/fail-closed startup tests remain green. The independent release CLI validator passed all 93 cases: 27 original, 45 numeric and 21 new struct checks, as well as the exact Rust suite. This is test evidence for the implemented subset, not independent proof of compiler or general memory safety.

The release `examples/structs.xeo` was built as an 8,656-byte native Linux x86-64 ELF, with executable SHA-256 `64ff84194e3cdd157b33ef603edce547ceb354165cf049c69c901c798bdd70c2`, and printed the expected four lines. The distinct example in this document was separately compiled/executed; a second documentation validation example also verified source-order initializers and that rebinding a var did not change a retained value. Exact release test evidence is separately recorded in the acceptance report.

The later [0.7 generic-aggregate extension](generic-aggregates.md) supersedes earlier limitations on user-defined generic struct/enum declarations only; inference, constraints, heap and ownership remain planned.
