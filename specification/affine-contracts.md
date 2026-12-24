# Symbolic checked affine integer contracts (0.51)

Xeo extends mandatory postcondition verification beyond the old exhaustive Bool/Int8/UInt8 finite subset. This experimental deterministic symbolic proof reasons about exact integer intervals and affine linear forms, not sampling or enumerating every input:

```xeo
fn double(x: UInt64) -> UInt64
    requires x <= 9223372036854775807
    ensures result == x + x
{
    return x + x
}

fn difference(a: Int32, b: Int32) -> Int32
    requires a >= -100000 && a <= 100000 && b >= -100000 && b <= 100000
    ensures result == a - b && result >= -200000 && result <= 200000
{
    return a - b
}
```

When all by-value parameters and result are in the legacy finite Boolean/8-bit subset, the earlier exhaustive algorithm remains selected and its proof artifacts unchanged. The affine path requires one or two primitive integer parameters and an integer result, a nongeneric nonthrowing direct-return function with at least one wider type in its signature. No external effects, nominal/aggregate/borrowed parameters, arbitrary calls, loops/branches or local statements in the proved function. Do not treat a supported Xeo function as proved merely because it compiles ordinarily.

## Exact admitted integer box

The optional `requires` must be a conjunction of direct parameter vs checked typed integer literal comparisons (equality, strict/nonstrict bounds in either direction). Intersect all bounds with each parameter's exact signed/unsigned fixed-width domain; contradictory or empty admission fails rather than passing vacuously. Nested checked integer literal conversions and negative literal bounds are recognized where provably total. Arbitrary arithmetic/variable comparisons, disjunction, unequal precondition and function calls are unsupported in this affine subset. Admission exactly describes the runtime predicate; the ordinary native callee still checks declared requires before the body, with fatal exit 78 on false, not a removable optimization.

## Checked affine reasoning

A value is represented internally as the mathematical affine form `c0 + c1*x + c2*y`. Primitive literals, parameter references, checked integer conversions, addition/subtraction, unary negation and multiplication by a constant affine factor are supported. Every literal, subexpression and parent result must be proved in its actual Xeo integer width **before** combining or simplifying it; cancellation therefore cannot conceal a checked intermediate overflow. Mathematical coefficient, endpoint and extremum calculations use checked i128 arithmetic; any internal inability to represent a proof calculation causes an explicit refusal, not approximation, wrapping or proof.

For the admitted independent parameter box, extrema of an affine form follow its exact coefficient signs. Conjunctions of affine integer comparisons in ensures are checked symbolically over this entire box. Substituting the returned affine form for result allows proving equalities and inequalities without enumerating up to 2^128 input vectors. All explicit arithmetic in ensures is also checked for intermediate width. Unsupported nonlinear products, division/remainder, arbitrary branches/short circuits or unsupported casts fail closed even if an alternative evaluation might prove them. Inequality of two forms is conservatively proved only where the difference has a strict sign across the box. The procedure may reject valid source but cannot count an unresolved obligation as success.

When a proof refusal has an actual counterexample, the verifier independently evaluates admitted concrete extrema using the checked typed model and reports a trap or false postcondition only if witnessed. Otherwise it reports unsupported/unproved. Unsupported shapes and symbolic internal representability limits are not invented counterexamples.

## Evidence and guarantees

A symbolic proof report identifies algorithm `checked_affine_integer_box_v1`, `enumerated:false`, each parameter's exact decimal min/max/cardinality, exact output extrema and expression-node count. The admitted Cartesian cardinality is the product of these exact factors (which can exceed machine integer capacity); it does not report a fabricated enumeration count. Mixed finite/affine runs identify both models and preserve finite counters. Only symbolic or mixed proofs use the `xeo-checked-contracts-v3` canonical evidence form, bound to exact consumed source SHA, embedded read-only via `XEO_CHECKED_CONTRACTS_V3` and hash-bound sidecars. Prior finite-only v1/v2 artifacts remain byte-identical under the same source/build settings.

This is genuine symbolic verification of a narrow checked typed-IR model with exact interval assumptions, not proof of native backend, verifier implementation, OS isolation, PostgreSQL data, transaction concurrency or correct business specification. Native differential tests provide separate evidence, not a machine-code proof. No general SMT, quantifiers, nonlinear arithmetic, database invariants or production verification claim. See [independent actual proof and native checks](../validation/milestone-0.51.md).
