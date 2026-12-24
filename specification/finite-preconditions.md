# Phase 0.21 — total preconditions and guarded conditional postconditions

Implemented/testing verified in Xeo 0.21.0. Extension of [0.20 finite postconditions](finite-postconditions.md): one optional explicit requires before required ensures, checked over the complete finite typed-IR model, actual mandatory native callee-entry guard. Conditional proof is not blanket native correctness or unchecked assumption.

```xeo
fn increment(x: UInt8) -> UInt8
    requires x < 255
    ensures result == x + 1
{
    return x + 1
}
```

One optional requires Bool expression before sole mandatory ensures. No standalone/reordered/duplicate clauses. Same 0.20 shape: non-main/non-generic/non-throwing 0..2 immutable by-value Bool/Int8/UInt8 params and same result subset, no param result, exactly one direct return expression. Precondition lowered against immutable original param slots before body and proof result, no result access. Exact Bool, no truthiness. Pure checked typed-IR pre/body/post, all structural nodes checked including dead/excluded; 8/16/32/64-bit intermediates, no calls/effects/refs/affine/aggregate/nominal/String/mutation/loop or branch statements.

## Conditional verification

For every valuation a in full finite domain D, R(a) must evaluate normally to Bool, including excluded inputs. False excludes from body/post; true requires normal nontrapping B(a) and true nontrapping P(a,B(a)). At least one admitted input required; vacuity rejected. No requires means admit all as prior. Deterministic first counterexample VERIFY-002 for precondition trap, admitted body/post trap or false; vacuity VERIFY-002. Unsupported VERIFY-001 or parser/type diagnostics. 32 obligations, 16,777,216 worst-case node cap; full domain × structural pre+body+post charged regardless exclusion. Actual visits incl pre recorded. Per function has_requires, total/admitted/excluded sum, pre visits (zero absent), structural/actual visits. No proof skip; check/build/run/xeoc/verify enforce declarations even unused. Explicit verify requires at least one ensures.

## Actual native callee gate

Same verified precondition IR retained on Function and emitted by checked expression codegen after scalar incoming args spilled, before body. False fatal exit78; no exposed unchecked alternate entry or source bypass. Runtime guard covers ordinary/generic callers and callers with catch context; not static call-site proof. Already evaluated caller arguments may have had effects; no rollback. Fatal78 is not recoverable, no catch/finally/resource cleanup promise on fatal process termination. Predicate proven total in model; actual compiler/native lowering/canonical ABI remain trusted, not proven. Ensures still proof-only; checked arithmetic remains. No new syscall/capability. No-requires source emits no new guard label/instructions and retains v1 proof executable behavior.

## Evidence

If any requires, canonical xeo-finite-model-v2 LF, source.sha256=<exact source SHA> LF, model=checked-typed-ir LF, tab-delimited ordered rows function, name:type params comma-joined, return type, has_requires true/false, total valuations, admitted, excluded, requires_evaluated_nodes, expression_nodes, evaluated_nodes LF. Read-only XEO_FINITE_PROOF_V2 NUL canonical NUL digest NUL, presence checked after link. Mixed no-requires admits all/zero pre visits. Report finite_exhaustive_typed_ir, source/exe/evidence SHA, per function and total counts, precondition_failure_exit78, assumptions/unsupported, gate runtime check. Provenance same digest. No-requires-only retains v1 marker/report, no-clauses no proof. Unsigned evidence, not independently checked certificate or runtime authority; verify matching executable SHA. See [0.21 evidence](../validation/milestone-0.21.md).

Not SMT, proof certificates, verified native lowering, static caller discharge, recoverable guard exceptions, old-state/reference/database contracts, general invariants, refinements or production assurance. Does not prove every untrusted input is admissible.
