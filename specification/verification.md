# Formal verification

The target language integrates pre/postconditions, invariant declarations, pure and ghost functions, old-state references, assertions, loop invariants, refinement types and quantifiers. Ordinary developers need not specify every function, but declared obligations are meaningful. Default language safety is not disabled for unannotated programs. Proof obligations required by a verification profile must pass; unknown/timeout/unsupported is not proof. Distinguish verified, executable runtime check, explicitly assumed, unresolved and unsupported; no report relabeling.

For `Γ;Δ;A ⊢ f`, generate path-specific verification conditions for typed preconditions, normal and exceptional exits, checked arithmetic, alias/resource ownership and capability preservation. State contracts can be proved only in the modeled semantics, including overflow and aliasing. Use weakest preconditions or equivalent SSA-based VC generation over typed IR; track source spans to counterexamples. Loop invariants require initiation/preservation/use, termination where declared includes decreasing well-founded measure. Existential/quantified/recursive methods need bounded decidability strategy, not silent fallback. Ghost state must be erased only after proof, cannot affect observable runtime behavior or expand capabilities.

Evaluate Z3 and cvc5; pin exact version/configuration, model arithmetic explicitly (bitvectors/mathematical integers with range obligations), enforce time/memory bounds. Independent proof checker/certificates where supported; otherwise solver is TCB and report states it. Unsupported solver theories/errors are diagnostics. Report dependencies, assumptions, source/code hash binding and proof status. Runtime checks may enforce contracts only when user/profile permits that declared status; unresolved proof requirements fail compilation/build. Never claim compiler, runtime or optimizer verified by proving business function contracts.

Example target:

```xeo
fn transfer(from: &mut Account, to: &mut Account, amount: Money)
    requires amount > 0
    requires from.balance >= amount
    ensures from.balance >= 0
    ensures to.balance == old(to.balance) + amount
    ensures from.balance + to.balance == old(from.balance) + old(to.balance)
{
    from.balance -= amount
    to.balance += amount
}
```

Proof assumes distinct exclusively borrowed accounts and checked decimal arithmetic, no concurrency/aliasing. A database transaction proof additionally requires exact schema and policies, concurrent writers, isolation and locking model, external triggers/functions, failures and transaction outcome. In-memory old-state conservation is not a proof of database serializability. Record solver assumptions and runtime checks separately.

**0.20 implementation update:** [Exhaustive finite typed-IR postconditions](finite-postconditions.md) introduces one explicit ensures on restricted pure functions with up to two finite Bool/Int8/UInt8 parameters. Actual total correctness under modeled checked IR, complete finite enumeration and counterexamples; no requires, SMT, proof certificate or machine-code proof. Prior no-proof milestones remain historical.

**0.21 implementation update:** [Total finite preconditions and native guard](finite-preconditions.md) adds optional requires checked for every finite input, nonempty admitted domain, conditional postcondition and actual mandatory native entry guard exit78. Prior no-requires model remains unchanged. No static caller proof, SMT, machine-code proof or database contract claim.

**0.51 status:** [Symbolic affine checked integer proofs](affine-contracts.md) reason over exact admitted integer boxes and checked typed-IR affine extrema, not enumeration; every arithmetic intermediate remains width-checked. Legacy finite proof artifacts unchanged. Actual native tests and independent evidence reconstruction are separate from typed-model proof; no solver/native compiler/database formal correctness claim.

See [0.62 bounded relational integer affine contracts](relational-affine-contracts.md) for direct ordered parameter comparisons and exact clipped-domain integral vertices.

See [0.65 exact upper-sum relational affine contracts](sum-relational-affine-contracts.md) for overflow-safe unsigned credit conditions.
