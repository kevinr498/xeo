# Phase 0.11 — native typed recoverable exceptions

Implemented and tested in Xeo 0.11.0, experimental single-file Linux x86-64 compiler. Restricted statically declared recoverable exceptions with an independent native tagged control-flow ABI, not universal failure cleanup, dynamic exceptions, stack unwinding or formal proof. Existing checked arithmetic/integrity/bootstrap failures remain fatal, not recoverable exceptions. Existing capabilities unchanged.

## Grammar and error identity
```ebnf
function = "fn" IDENT [ type_parameters ] "(" [ value_parameter_list ] ")" [ "->" value_type ] [ "throws" error_type { "," error_type } ] block ;
throw_stmt = "throw" expression ;
try_stmt = "try" block catch_arm { catch_arm } ;
catch_arm = "catch" error_type [ "as" IDENT ] block ;
error_type = primitive_backed_distinct_type | in_scope_type_parameter ;
```
One–16 explicitly declared distinct error types per throws list; no trailing comma. One–16 typed catch arms required per try; duplicate/impossible catch rejected. `throws`, `throw`, `try`, `catch`, `as`, `finally` reserved keywords. `finally` deliberately unsupported and rejected. No try expression, wildcard/catch-all, bare rethrow, subtype catch, dynamic error or automatic wrapping. Existing distinct nominal scalar types are the only admitted recoverable error identities; same backing representation remains incompatible, and primitive directly thrown fails. Throw expression can be any exact distinct scalar value including already-bound error; evaluate once, then dispatch; if evaluation itself throws an error, propagate that instead. Catch optional `as` binding immutable exact nominal payload in handler lexical scope; omitted binding discards payload. To inspect ordinary underlying scalar, use explicit unwrap. `throw e` explicit rethrow. Generic type parameter in declared throws/catch is substituted as part of existing concrete generic specialization, and each specialization must resolve exact nominal scalar error type. No inferred effect parameters or generic universal proof.

```xeo
import std.io
type NotFound = distinct Int
type Busy = distinct Int
fn lookup(found: Bool) -> Int throws NotFound, Busy {
    if !found { throw NotFound(404) }
    return 42
}
fn main() {
    try {
        io.println(lookup(false))
    } catch NotFound as e {
        io.println(unwrap(e))
    } catch Busy {
        io.println("busy")
    }
}
```
Expected 404 newline. Busy is declared upper bound even if never raised directly by lookup; its catch is considered potentially reachable at typed call boundary.

## Static effect and flow semantics
Each function signature contains an explicit set of permitted concrete recoverable errors, empty by default. Every typed call contributes callee's **entire declared set** plus effects in all argument expressions; every throw contributes exact nominal type plus payload evaluation effects. Compiler checks every concrete body, including all branches and short-circuit operands even if not executed; no runtime effect inference or optimization removing obligation. Unused declared errors allowed (upper bound), duplicate declarations rejected. Unhandled actual static effects must be a subset of function declaration; otherwise compile failure with undeclared error names. `main` cannot declare or propagate recoverable exceptions. Normal valid result remains exact declared return type; no implicit conversion to Result.

Try analyzes protected block with independent effect set, then restores outer accumulated effects and analyzes each catch body in outer context. Each caught error must appear in protected block's escaping set (after nested catch effects), no duplicate catch. Match exact type only; multiple catches may handle different nominal types sharing backing. Remove only explicitly caught types; unmatched errors propagate to outer try or function declaration. Handler effects are not caught by sibling handlers of same try; rethrow to enclosing handler/caller is explicit. A successful protected block skips all handlers; failure enters only matching handler, and normal handler completion rejoins after try. Return inside protected or handler exits function normally; throw is terminal. Try is considered terminal only if protected block and every handler terminal, conservatively; ordinary non-Unit return completeness and unreachable-code checks apply. No promised rollback of previous ordinary side effects/mutations. No duplicated execution of code prior to failure. Fatal arithmetic/integrity/startup/IO traps are not typed error effects and bypass catch.

## Deliberate lifetime interaction boundary
Upon fully instantiated source, presence of any declared throws or try/throw statement enables conservative whole-source exception mode. That source cannot use affine Owned/ArenaBox parameters/results/locals or own/take/allocate/extract/drop expressions, nor reference parameters. This applies even unrelated or unexecuted code and temporary argument expressions, not just a visibly live resource in the protected block. Existing nested affine storage rules remain. Borrow expressions cannot be used without supported ref parameter. The restriction prevents partial argument moves or resource allocation with skipped cleanup while defining exception ABI; no claim of destructor unwinding or safely combining previous arena/borrow features with exceptions yet. Copy-only aggregate arguments and local values are supported; function with nonempty declared throws must have scalar (primitive/nominal) or Unit success result, not aggregate success result. Nonthrowing functions with fully handled try can return ordinary finite aggregate using old hidden-return ABI. Existing max6 explicit args (five for aggregate return), finite layout/frame limits remain. No finally, async exceptions, concurrency cancellation, cleanup callbacks, heap/resource RAII or general exception/ownership integration.

## Native tagged ABI and control transfer
All distinct nominal declarations assigned deterministic internal positive tags in sorted name order, 1-based; not public stable serialization/foreign ABI. Native throwing function returns RAX typed success or exact scalar error payload and RDX tag (0 success, nonzero exact nominal error). Normal explicit success return and Unit fallthrough clear RDX; call site inspects RDX only for statically declared throwing callee. Nonthrowing functions keep prior ABI. After failure do not execute remainder of current expression, argument list, constructor, assignment, return or print; previously completed operations not replayed. Native exception jump discards transient machine-stack operands by restoring statement-level evaluation depth (including prior call arguments and binary LHS pushes); frame locals and ordinary aggregate scratch remain pinned for current activation. Nearest enclosing protected block selected by statically emitted labels; exact tag compares before storing payload into catch binding. Unmatched tag forwarded to outer handler or exception epilogue; catch body generated with outer target, not same handler dispatch. Exceptional function epilogue validates nonzero tag against its declared set; undeclared/invalid tag traps via UD2/SIGILL instead of arbitrary propagation. No handler/propagation target also UD2. Source cannot forge tags or reinterpret payload types; no OS exception stack unwinding, no new syscalls. Error tag/RAX preserved through ordinary frame leave/ret. No universal corrupted-state defense or formal proof.

Diagnostics: EXC-001 invalid/duplicate/too many declared error types, main throws, bad throw/catch type, catch count, unsupported finally; EXC-002 unhandled undeclared recoverable effects; EXC-003 duplicate or statically impossible catch; EXC-004 affine/ref/throwing aggregate-return excluded combination. Prior TYPE/FLOW/NAME/PAR remain.

## Validation
61 Rust tests passed (four new, 12 positive and 44 rejected source cases; native recursion/multiple effects, nested try/rethrow/generic concrete, partial call/binary stack restoration without side effect replay, fully handled ordinary aggregate result, throw payload may raise other error; checked fatal exit70 uncaught; test-only corrupted exceptional epilogue tag causes SIGILL). Independent 409/409 CLI tests (43 new native exception acceptance cases) including both success and failure, exact nominal effect checks, typed catch bindings, recursion, operand/argument partial failure and no replay, excluded affine/arena/ref resource paths, fatal trap. `examples/exceptions.xeo` 8,688-byte native ELF SHA-256 `a118be067df05137269c33cb078c103b0a82053aaaba0d430859a99e0e4cb6fe`, prints Ada, 99 and Finished. No formal proof, general destructor cleanup or production assurance.

The later [0.12 native finally](finally.md) supersedes the earlier restriction on finally; copy-only exception-mode restriction persists and generalized resource unwinding remains unsupported.

The later [0.13 exceptional arena cleanup](exceptional-cleanup.md) permits local affine/arena owners with conservative whole-expression and lexical-floor restrictions in exception mode. Affine signatures, reference parameters and general ownership unwinding remain excluded.
