# Static types and validation

The [0.2 numeric and nominal reference](numeric-nominal.md) specifies implemented integer widths, explicit conversions and primitive-backed distinct types. The [0.3 finite structs reference](structs.md) specifies named field initialization, static identity and by-value copies for bounded nonrecursive aggregates. The [0.4 enum/match reference](enums-match.md) specifies tagged finite sum values and exhaustive constructor matching statements. Most additional types below remain target features, including UUID, Decimal, refinement types, generic ADTs and Secret.

## Target typing rules

Types include fixed-width signed/unsigned integers, Bool, IEEE float (specified width/rounding), arbitrary precision integers, fixed-precision Decimal, Unicode String, byte arrays, fixed arrays and dynamic collections, tuples, structures, algebraic sums, generics, traits/interfaces, Optional and Result, nominal aliases and refinements. The type environment has no `Any`, universal dynamic record, nullable reference, unchecked pointer, untrusted cast or implicit numeric narrowing. Generic constraints must be statically decidable; existential packaging, if introduced, must preserve capabilities and type witnesses without dynamic type erasure. Reflection/serialization cannot create an unrestricted object.

`type InvoiceId = distinct UUID` and `type CustomerId = distinct UUID` define incompatible nominal types. Construction/conversion requires an explicit checked API, even if representation identical. Money uses declared precision and rounding. Refinement `T where p(value)` is inhabited only by a T that satisfies pure, total predicate p. Compiler proofs can introduce a refined value; otherwise call an explicit validator returning a refined value or typed failure. External data enters through `Untrusted<T>` and stays untrusted until context-specific validation. JSON uses a closed sum of typed constructors when schema unknown, or schema decoding into validated type; it is not a dynamically typed variable. An Optional must be pattern-matched or safely transformed; cannot unpack unchecked.

## Arithmetic and operators

Checked arithmetic default. Wrap/saturate only via explicit named operations with defined semantics. Integer literals must be representable in inferred/annotated target type; no silent widening that changes function signatures. Decimal models scaled integer with explicit range/rounding: e.g. Decimal<2> multiplication may require rounding policy/overflow check; do not implicitly route through Float. Bounds checks enforced before collection access; static proof can remove a check only when preservation is established. Numeric exceptions and recoverability are versioned. Bool is not an integer.

## Inference

Infer local types from expressions plus annotations; report ambiguous literals/generics, avoid global backtracking that makes diagnostics unpredictable. No implicit coercion between distinct nominal identifiers. Type-changing assignment rejected. Require explicit types in public contracts, ABI and model fields unless deterministic stable inferred signatures are exposed and checked. Constructors must initialize every required field before value publication. Generic implementations are checked against bounds, and each specialization obeys the declared effect/capability ceiling.

## Information flow

Treat `Secret<T>` as a protected class with no ordinary display, debug, serialization, equality timing guarantee or conversion back into raw T. Secrets may move only to explicitly authorized destination-specific sinks; disclosure is a narrowly scoped capability and audited. Logs, telemetry, frontend assets, crash reports, compiler output and query parameters are separate sinks. Unknown or external data is `Untrusted<T>`; context-specific safe SQL parameters, URLs, HTML, path types, HTTP headers, shell arguments and structured schema are distinct, not interchangeable sanitizers. Parameter binding is the default for SQL. HTML escaping must depend on rendering context. Avoid overclaiming complete information-flow security: timing, cache, resource and physical side channels remain out of scope until validated.
