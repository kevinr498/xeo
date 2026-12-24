# Bounded relational affine integer contracts (0.62 experimental)

The wider checked typed-IR affine verifier retains the original independent-box and finite verification models. It now additionally supports exactly two equal primitive integer parameter types and one direct distinct ordered parameter comparison, normalized to a−b ≥ d, where d is 0 or 1 for non-strict or strict order. The predicate may be conjoined with existing direct parameter/literal bounds. Arbitrary arithmetic, disjunction, multiple relations, nominal/Boolean symbolic types and general polyhedra are excluded. The original native precondition remains the direct checked typed comparison, not an artificial subtraction that could overflow.

```xeo
fn debit(balance:UInt64,amount:UInt64)->UInt64
    requires balance>=amount && amount>0
    ensures result==balance-amount
{ return balance-amount }
```

The admitted domain is an integer box clipped by one half-plane boundary a=b+d. Candidate vertices are the four box corners and intersections of the boundary with box edges, filtered against all bounds and relation. Because this restricted boundary has coefficients ±1 and integral bounds/d, every clipped-polytope vertex is integral. A deterministic sorted deduplicated set of these feasible vertices is exact for affine minima and maxima over the admitted integer domain, including point or segment intersections. Contradictory box or empty domain is refused instead of vacuous success.

Affine normalization and evaluation use checked mathematical i128 coefficients, operations and vertex values. Every checked runtime intermediate, casts, arithmetic and return width is evaluated against exact extrema; algebraic cancellation cannot hide a preceding overflow. Mathematical comparison proof is checked without wrapping. Unsupported or unrepresentable expressions refuse proof. A reported counterexample must be a concrete admitted value observed by the actual typed-model evaluator to trap or falsify the contract. Unresolved cases remain unsupported, not inferred witnesses.

The new canonical XEO_CHECKED_CONTRACTS_V4 evidence contains exact normalized relation parameter indices, difference, box bounds, deterministic integral vertices and result extrema. JSON identifies the algorithm as checked_affine_integer_order_polytope_v1, distinguishes box bounds from the admitted domain and explicitly says not enumerated. No cardinality claim is made for the clipped integer domain. Source, proof and executable hashes retain the existing exact binding in a read-only ELF evidence region. Legacy box-only and finite artifacts remain unchanged.

The [tracked example](../examples/relational_proof/verified.xeo) executes native checked debit. Excluded operands still trigger the mandatory native precondition gate. The new relational symbolic evidence is initially limited to pure ordinary code: existing verified DB profiles explicitly reject it until a separately designed and tested integration. The proof is over checked typed IR only, not a proof of the generated native code, arbitrary relational inequalities/SMT, PostgreSQL or live concurrent state.
