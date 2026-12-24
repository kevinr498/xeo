# Phase 0.12 — native deterministic finally control flow

Implemented and tested in Xeo 0.12.0, experimental single-file Linux x86-64 compiler. Extends [0.11 native typed recoverable exceptions](typed-exceptions.md) with one statically checked, shared native finalizer body for each try statement. Deterministic finalization along supported normal and recoverable control transfers, not general ownership/resource unwinding, forced termination proof, async cancellation, or production security assurance.

## Grammar and static restrictions
```ebnf
try_stmt = "try" block { catch_arm } [ "finally" block ] ;
catch_arm = "catch" error_type [ "as" IDENT ] block ;
```
At least one typed catch or finalizer is required. zero catches plus `finally` supported; one finalizer at most, after all typed catches. Standalone finally, repeated finally or a catch after finally rejected. 0.11 exact nominal error types, at most 16 typed catches and 16 declared throws, duplicate/impossible catches, catch scope/binding and declaration rules unchanged. No try expression, catch-all, return from finalizer, replacement of pending error with escaping effect, or recoverable finally failure.

```xeo
import std.io
type Missing = distinct Int
fn lookup(found: Bool) -> Int throws Missing {
    try {
        if !found { throw Missing(404) }
        return 42
    } finally {
        io.println("lookup complete")
    }
}
fn main() {
    try {
        io.println(lookup(false))
    } catch Missing as e {
        io.println(unwrap(e))
    }
    try {
        io.println(lookup(true))
    } catch Missing as e {
        io.println(unwrap(e))
    }
}
```
Expected `lookup complete`, `404`, `lookup complete`, `42`, each newline. Pending return and error both preserved after finalizer executes.

A finalizer is lexically separate from protected block and handlers; locals within protected/catch scope unavailable inside finalizer. It sees surrounding ordinary initialized locals and can update them under usual var rules. Static effect analyzer checks finalizer in fresh independent effect context, preserving already-computed protected/catch/outer effect set. Reject any escaping recoverable effect in finalizer even if enclosing try would catch or function declares it. Reject lexical return anywhere inside finalizer including in nested conditionals, match, loops and nested try/catch/finally. Ordinary called function's internal return unaffected. A locally nested try may catch a locally raised recoverable error entirely within finalizer; inner locally handled effects can execute without changing saved original pending continuation. Finalizer must not be statically terminal; no general loop termination proof. After normal finalizer completion, original pending result or error is resumed; changes to surrounding ordinary local values do not recompute return expression or error payload. Full effect union/ret completeness remains conservative on normal protected/catch paths: try terminal if protected body and all catches terminal. No rollback of prior side effects or statement replay.

## Exactly-once supported control transfer
For each entry into protected region, finalizer executes exactly once on a supported control transfer when execution reaches it: normal fallthrough, caught error whose handler completes normally, unmatched typed error, error thrown/rethrown by handler, return from protected body or handler. Exact catch dispatch for protected errors occurs before finalizer; an error from handler never invokes sibling catch of same protected region; it enters finalizer then propagates outward. If evaluating a return or throw expression raises a recoverable error, route error through same protected/handler rules rather than pretending return/throw payload succeeded. After finalizer, continue after try on normal path, return original value on pending return (not reevaluated), or propagate original tag/payload on pending error through nearest enclosing handler/finalizer. Nested finalizers run innermost first then enclosing, each once for its supported exit; normal execution inside inner try completes inner finalizer before proceeding. No promise of execution when a fatal checked arithmetic/integrity/startup/IO failure terminates process, a loop never terminates, process killed, or external catastrophe occurs; fatal failures are not recoverable typed exceptions. No rollback of output/effects previously performed.

## Native pending-state lowering
Compiler reserves three unique qword local slots per try with finalizer, counted with ordinary locals/aggregate scratch/hidden result under 4,096-qword frame maximum. Dedicated slots: private pending kind, saved RAX payload (scalar return/error), saved RDX tag (error). Kind 0 normal, 1 return, 2 error. Every supported entry to one shared finalizer label initializes kind; on return save already evaluated RAX; on error save RAX and exact RDX tag, after discarding transient expression/argument stack as in 0.11. No dynamic call stack unwinding. In ordinary aggregate-returning functions with fully handled effects, return object already copied into hidden caller-owned result destination before finalizer; later local mutations do not modify saved copy. During finalizer execution outer exception/return target disabled (static rules forbid escape); its own nested local catch/finalizer contexts allowed. Unexpected escaping tag traps, not permitted to replace pending state. After ordinary finalizer completion restore outer control targets, inspect kind and dispatch normal/return/error; invalid private kind uses UD2/SIGILL. Return restores saved payload, normal throwing-function return clears RDX; error restores saved payload/tag and propagates. Nested finalizers use independent frame slots; calls use own activation. One finalizer implementation (not duplicated per control route) prevents code path reexecution. No source access to private state or native pointer. Prior finite layout/ABI/stack limits and no new capabilities.

## Lifetime boundary and evidence
Whole-source 0.11 restrictions unchanged: any throws/try/throw enables exception mode and bars affine Owned/ArenaBox and reference parameters/use, including unrelated functions or temporary partial call arguments. Copy-only finite aggregates can be local/argument values, fully handled ordinary aggregate return valid, declared throwing aggregate success result still prohibited. Thus this is deterministic native **control-flow finalization of ordinary copied values** only, no ArenaBox cleanup on recoverable error, user destructor, async cancellation, borrow unwinding or generalized memory safety proof. Diagnostics EXC-005 lexical return or terminal/escaping-finalizer effect, EXC-001 missing catch/finalizer and malformed limit cases, prior PAR for repeated/order-invalid syntax, TYPE-007 frame exhaustion, existing typed exception diagnostics unchanged.

67 Rust test functions passed (six new, 13 positive/31 rejection programs, exact 4,096-qword frame passes/additional three fails, actual native all completion paths/nested finalizers and same-tag local error preserves original pending payload, fatal trap bypass, trusted emitted-assembly invalid pending kind SIGILL). Independent CLI suite 448/448 (39 new cases): normal/return/caught/unmatched/rethrow and nested paths, pending scalar/aggregate and error preservation, lexical/effect/ownership restrictions, real fatal trap bypass. `examples/finally.xeo` 8,664-byte native ELF SHA-256 `9b6a36d6467a59ee5e785eaaf2459f5f58eaae681edf597974d8082fea38d099`, prints Calculation finished, 42 and Done. No production guarantee or formal proof.

The later [0.13 exceptional arena cleanup](exceptional-cleanup.md) permits local affine/arena owners with conservative whole-expression and lexical-floor restrictions in exception mode. Affine signatures, reference parameters and general ownership unwinding remain excluded.
