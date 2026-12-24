# Phase 0.13 — bounded exceptional cleanup of native arena locals

Implemented and tested in Xeo 0.13.0, experimental single-file Linux x86-64 compiler. Extends [0.10 actual bounded arena](native-arena.md), [0.11 typed recoverable exceptions](typed-exceptions.md) and [0.12 deterministic finally](finally.md). Native lexical cleanup now releases local ArenaBox cells on supported recoverable failure transfers and returns through finally, before entering a handler/finalizer that cannot see the abandoned local. This is narrowly checked scope cleanup for private scalar arena cells, not general resource-destructor stack unwinding, arbitrary heap, foreign exception ABI, concurrency or formal memory-safety proof. No new syntax or OS capabilities.

## Implemented local resource combination
0.11–0.12 whole-source affine ban is relaxed for **local** affine values. Source that includes any throws/try/throw after concrete specialization still excludes affine Owned/ArenaBox formal parameters and results in every function (even nonthrowing or unrelated), and all reference parameters/borrows. Existing finite aggregate/Optional/Result nesting restrictions remain. Throwing function success result remains scalar/Unit only; copy-only aggregate ordinary function results with fully handled exceptions remain allowed. `own/take`, `allocate/extract/drop` and affine local transfers/rebinding allowed subject to two additional restrictions. No affine cross-call transfers while exception mode active, no affine storage or arbitrary handles.

### No partially evaluated affine expression on a recoverable call edge
A complete typed expression may contain affine ownership activity or a call declaring recoverable errors, but not both. Compiler recursively scans typed IR: affine result type, MoveLocal, arena allocation/extraction/drop, wrappers and nested operations/constructor fields/arguments count as affine activity; any call to function with nonempty declared throws counts as recoverable regardless actual runtime behavior. Checks all expression subtrees and nonexecuted operands conservatively. Reject `allocate(fail())`, `extract(box)+fail()`, `sink(extract(box),fail())`, `own(fail())` or conditional/compound call expressions mixing those activities; split into separate statements. An ordinary function that handles all exceptions internally has empty declared throws and does not contribute escaping recoverable effect. A throw statement's scalar nominal payload expression may use `extract(localBox)` if the expression has no potentially recoverable call: resource consumption completes before explicit throw is raised. Checked fatal runtime trap remains outside recoverable model; no cleanup promise for process abort. The restriction avoids a partially moved/allocated transient handle stranded on the operand stack, rather than claiming arbitrary-expression cleanup.

### Preserve enclosing ownership across a try region
Each try statement starts an innermost region floor at its first available local slot (before protected block). During checking of protected block, each catch arm and finally, reject move or whole rebinding of any affine local whose declaration slot predates that innermost floor, even if it would only occur on successful path or reinitialization. Ordinary copy types remain assignable. Local owners declared within active region may be consumed, reassigned and dropped subject to normal affine availability; nested try establishes its own floor so a resource from its enclosing protected/handler/finalizer block cannot be moved inside the nested region. Protected/handler/finalizer have separate lexical scopes (cannot refer to each other's locals). At each catch/finalizer start and after try, restore pre-try outer may-moved state; no uncertainty about preexisting owners is introduced by either success or failure. Conservative restriction excludes some otherwise safe cases until full failure-edge ownership dataflow is implemented. No implicit copy or borrow of affine value.

```xeo
import std.io
type Missing = distinct Int
fn fail() throws Missing {
    let local = allocate(7)
    throw Missing(404)
}
fn main() {
    let outside = allocate(42)
    try {
        let temporary = allocate(1)
        fail()
    } catch Missing as e {
        let local = allocate(2)
        io.println(unwrap(e))
    } finally {
        let finalLocal = allocate(3)
        io.println("cleanup complete")
    }
    io.println(extract(outside))
}
```
Expected 404, cleanup complete, 42, each followed newline. `fail` releases its local on exceptional exit; protected temporary released before catch; catch and finalizer locals released on respective normal exits; outside owner preserved until extracted after try.

## Actual native lexical unwinding
Every function still zero-initializes all ArenaBox handle slots before parameter initialization. Each move clears source handle, release skips sentinel zero (moved/uninitialized/already released), nonzero release clears slot then validates/frees arena cell. Ordinary scope fallthrough and loop backedges drop locals in reverse declaration-slot order. Handler normal fallthrough now explicitly drops its own arena locals, finalizer normal scope cleanup unchanged. Shared normal function epilogue drops remaining live cells. For declared-throwing successful return, RAX success payload preserved and RDX explicitly restored to zero after native release helpers (which otherwise clobber RDX); Unit fallthrough same. Exceptional epilogue still validates declared tag.

Compiler assigns each try an abandoned-slot range from before checking protected block through all handler declarations, excluding that try's own finalizer slots/locals (outer ranges may contain nested finalizer slots). An exception target associates label with this range; function propagation target range covers all local slots. When recoverable error transfer occurs, discard transient machine-stack operands to statement depth zero, preserve RAX payload and RDX tag, reverse-drop nonzero arena slots within target's abandoned range, restore payload/tag, then jump to handler dispatch / finalizer error entry / exceptional epilogue. This occurs before handler or finalizer runs, allowing immediate allocator reuse. Range can include unentered handler slots or slots already cleaned by inner scope; zero sentinel skips, not second release. It excludes surrounding owners that remain visible at handler/finalizer. Unmatched protected error or handler error with no finally routes toward enclosing target and cleans additional scopes exited there; already-cleared slots stay zero. If no valid target for unexpected error, fatal integrity trap remains (no recovery promise).

When returning through nearest finally, preserve already-evaluated RAX/RDX, release its abandoned-region live arena locals before entering finalizer's pending return label. Aggregate ordinary result already copied to hidden caller-owned destination before cleanup. Existing three pending-state slots preserve exact return/error continuation during finalizer; finalizer may create local arena owners and handle its own nested errors, releasing those locals through normal/nested exceptional scope rules. Finalizer still cannot return or propagate recoverable error. On resume of original pending error/return, subsequent route drops additional exited outer scopes; final ordinary epilogue drops remaining outer handles. No duplicate destructor work; sentinel zero used across all routes, errors preserve exact payload/tag across allocator helpers. Finalizer executing a fatal trap still aborts without normal cleanup. Ordinary no-finally return takes shared epilogue, releases every still-live handle once. Recursive calls have independent frame slots but same private 128-cell arena, preserving previous capacity and fatal71/72 behavior. Only compiler-owned arena release supported; no arbitrary user cleanup/FFI/OS resource or concurrency.

## Diagnostics and evidence
EXC-004 still rejects affine argument/result/reference signature mixing and throwing aggregate success result. EXC-006 rejects cross-region affine moves/rebindings and expression combining affine ownership activity with a declared-throwing call. Existing MOVE, BORROW, TYPE, EXC and flow rules remain. Recoverable control transfers clean only exited lexical arena ownership; fatal termination does not promise cleanup.

72 Rust test functions passed (five new, 14 positive/27 rejection source cases; native 3,000-loop multi-route cleanup, full 127/128 slots released before catch/finalizer while enclosing retained; 128 released on early return before finalizer; partial-expression stack cleanup preserves exact error payload; normal scalar/Unit/finally success with live arena tested after RDX status-regression fix). Independent CLI suite 481/481 (33 new tests) checks thousands of caught/propagated/rethrow/return/finalizer owner reuse, outer owner retention, exact release before handler/finalizer, scalar/Unit status preservation and conservative rejects. `examples/exception_cleanup.xeo` 8,712-byte static ELF SHA-256 `268f1a19d22b2086b9f8d99f157162af0d64935c869d739db4586dc7d5e979f3`, prints 1000 and Still available. No generalized resource/heap/destructor proof.
