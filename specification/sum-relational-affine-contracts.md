# Exact unsigned upper-sum relational affine contracts (0.65 experimental)

The bounded wide-integer symbolic verifier now supports exactly one additional relation for two distinct equal unsigned primitive integer parameters. The native precondition must directly have shape amount ≤ TYPE_MAX − balance (or strict <), optionally conjoined with the existing direct parameter/literal bounds. TYPE_MAX must be exactly the common type's maximum. This original subtraction is total over the complete unsigned input domain; using a smaller constant or signed unsafe subtraction is not accepted. Arbitrary arithmetic comparisons, multiple relations, disjunction and unsupported nonlinear operations are refused.

```xeo
fn credit(balance:UInt64,amount:UInt64)->UInt64
    requires amount<=18446744073709551615-balance && amount>0
    ensures result==balance+amount
{ return balance+amount }
```

For proof only, the relation is normalized mathematically to x+y≤TYPE_MAX (strict to TYPE_MAX−1), with checked i128 work. Exact integer box corners and the intersections with the boundary x+y=cap are filtered against the entire conjunction and deduplicated deterministically. The restricted slopes ±1 and integral edges produce integral vertices; affine extrema over the full admitted integer set equal extrema at those vertices. Empty domains do not prove anything. Every checked intermediate and return width is checked before algebraic combination; unsupported work or unrepresentable mathematical coefficients refuse the obligation. Counterexamples are emitted only after the concrete admitted candidate is confirmed by actual checked typed model evaluation.

The distinct v5 canonical sum-relational-affine evidence includes exact original box bounds, unit sum coefficients, normalized maximum sum, sorted feasible vertices and exact result extrema. It binds the source and executable via the existing read-only ELF proof region; JSON algorithm checked_affine_integer_sum_polytope_v1 declares symbolic exact reasoning, not enumeration or made-up cardinality. Old finite/independent-box/order-relation-only output remains unchanged.

The [tracked native credit example](../examples/sum_relational_proof/verified.xeo) demonstrates the proved relation. Excluded data triggers the original native precondition gate, not an unguarded runtime sum. New sum-relational proof evidence is initially limited to pure ordinary native source; all prior DB verified profiles reject it until an explicit later integration. This is checked typed-IR mathematics, not proof of native codegen, PostgreSQL, external writers or general business concurrency invariants.
