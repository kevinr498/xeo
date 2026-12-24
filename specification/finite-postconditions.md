# Phase 0.20 — exhaustive finite typed-IR postconditions

Implemented and tested in Xeo 0.20.0. Experimental proof by complete finite enumeration, not SMT, sampling, or verification of compiler/generated machine code. Proves an explicitly declared total postcondition for every input of accepted annotated functions under the modeled typed-IR semantics; unannotated functions retain baseline checks, not thereby proven.

## Grammar and scope

```xeo
fn same(a: UInt8) -> UInt8
    ensures result == a
{
    return a
}
```

Exactly one ensures Bool expression after signature before body; non-entry, non-generic, non-throwing function, zero to two immutable by-value parameters and return exactly Bool, Int8 or UInt8. Parameter named result forbidden. Exactly one direct return expression, no statements, blocks, branches, loops, locals or mutation. Body lowered before introducing immutable contract-only result slot, excluded from actual native frame; original parameters and logical result available only in postcondition. Clause Boolean, no implicit conversion. Entry/listener, generic templates and throws reject before specialization; no annotation loss. No requires yet.

## Model and actual verification

D(Bool)={false,true}; D(Int8)=-128..127; D(UInt8)=0..255. Enumerate full Cartesian product in declared parameter order, ascending values, last param fastest; zero params one empty tuple. Every valuation a must yield a normal nontrapping typed IR return B(a), and evaluating P(a,B(a)) must be Bool true and nontrapping. Domain max65536, no assumptions excluding inputs, no unknown or partial success. Verification is over typed IR, no runtime postcondition emitted; native body retains checked arithmetic, backend/toolchain/compiler/runtime trusted, not independently proven equivalent.

Structural validation checks every typed node even short-circuited dead operands. Supported primitive Bool/integer literals, immutable parameter/result reads, unary operators, existing checked integer conversions, arithmetic/comparison/equality and Bool short circuit. Intermediate integers can use supported 8/16/32/64 signed/unsigned widths, finite signatures restricted. Canonical literal sign/zero decoding, i128 checked intermediates and width range tests; checked conversions never truncate. Left-to-right evaluation, exact short circuit. Signed division truncates toward zero; remainder consistent with native semantics; zero divisor and signed min/-1 division or remainder trap. Overflow/underflow/narrowing/sign failure trap; oversized i128 product cannot be valid UInt64 result. No Bool numeric coercion. Reject nonprimitive, nominal, aggregate, String, arbitrary calls (including other verified functions), printing, effects, ownership/arena, references or field access. Other ordinary functions may use prior supported features but are not proven.

## Resources and diagnostics

Max32 obligations/source and 16,777,216 worst-case expression node visits total. For each obligation structural body+clause node count multiplied by exact domain size, checked and charged against source-wide budget before evaluation. Actual visits measured, <= structural bound due to short circuit. Existing source/token/AST limits apply. VERIFY-001 unsupported signature/body/model or no declared obligation for explicit verify; VERIFY-002 deterministic first counterexample typed parameter values, body trap or result and post trap/false; VERIFY-003 deterministic budget exhausted/overflow. Ordinary parser/type diagnostics remain. Check every declaration even unused, no proof skip, no solver timeout claimed success. xeo check/build/run and xeoc share pipeline; xeo verify SOURCE requires at least one declared obligation. Failed build/check cannot publish replacement artifacts or execute stale artifact.

## Evidence and TCB

Report formal_verification finite_exhaustive_typed_ir, per-function typed parameters/result, exact successful valuations, structural nodes/actual evaluated nodes and totals. Property total normal return and declared Bool ensures for every modeled input. Exact source/executable SHA256 and proof evidence SHA; assumptions and unsupported features recorded. Canonical proof evidence starts xeo-finite-model-v1 LF, source.sha256=<SHA> LF, model=checked-typed-ir LF, rows in checked function order (tab-separated function, comma-separated name:type parameters, return type, valuations, expression_nodes, evaluated_nodes; LF). Hash canonical bytes, embed read-only XEO_FINITE_PROOF_V1 NUL canonical NUL SHA NUL; linker evidence check and provenance repeats digest. No signed certificate, independent proof checker or mutable runtime authority. Changed clause changes source-bound evidence even if native instructions identical. Unannotated build retains prior no-proof report; no new runtime capability. Trusted compiler/parser/type checker/IR/verifier/native codegen/toolchain/kernel/host. See [measured evidence](../validation/milestone-0.20.md).

No preconditions, old-state, loop invariants, refinement/quantified/SMT contracts, proved ownership/security/concurrency/database transactions, proof certificates or machine-code/compiler verification yet. Future requires must enforce callers (static proof or runtime check) rather than unchecked premises.

**0.21 implementation update:** [Total finite preconditions and native guard](finite-preconditions.md) adds optional requires checked for every finite input, nonempty admitted domain, conditional postcondition and actual mandatory native entry guard exit78. Prior no-requires model remains unchanged. No static caller proof, SMT, machine-code proof or database contract claim.
