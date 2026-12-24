# Phase 0.26 — actual typed native result handler

Experimental extension of the [0.25 brokered integer assertion](postgresql-native-assertion.md): a real value from one compiler-checked SELECT, or explicit absence, becomes a normal Xeo Optional value passed to an ordinary compiler-checked native handler. No host-language evaluator or arbitrary SQL. The trusted broker is still required; no general Xeo database result expression, standalone DB application, multi-query scope, mutation, pool, tenant isolation or production claim.

```xeo
import std.db
type RowId = distinct Int32
@table("native_rows") model Row {
    @primary id: RowId
    rating: UInt8
}
query find(id: RowId) {
    SELECT rating FROM Row WHERE id = :id
}
fn handle(row: Optional<UInt8>) -> Bool {
    match row {
        None => { return false }
        Some(v) => {
            let adjusted: UInt16 = UInt16(v) + 10
            return adjusted > 50
        }
    }
}
fn main() {
    db.applyOne(find, RowId(7), handle)
}
```

## Grammar, types and ordinary compiler reuse

Closed schema and static query declarations as before, followed by exactly one ordinary handler function immediately before a terminal no-arg main containing only db.applyOne(query identifier, exact typed integer literal, handler identifier). The handler is named exactly as the entry specifies, not a schema nominal/model/query name or main. No other functions, imports, executable statements in main or general DB calls. Exactly one query parameter and one nonnullable integer projection, at_most_one metadata; same supported 8/16/32/64 signed/unsigned integer and distinct integer nominal identities/widths as 0.25. Nonnullable projection means absence is not SQL NULL. Handler signature precisely Optional<projected logical type> by value -> Bool, not a reference, generic or alternate type. Nominal payload retains domain identity; primitive underlying type does not substitute. No implicit conversions.

Parse handler through ordinary parser with its generic-instance map; construct normal Program containing relevant integer distinct declarations, the handler and synthetic empty Unit main. Ordinary specialization and semantic/type checks, including exact resolved concrete two-word Optional ABI and exhaustive match, produce typed IR. Synthetic main is not callable by source. Require exactly two functions in checked program, handler plus synthetic main; no effects, listener, arena or proof obligations. Then recursively whitelist every checked IR node/type, including dead/short-circuited operands and all arms and payload binders. Allowed types integer, Bool, integer nominal and exactly the concrete Optional<projection> (no arbitrary generic aggregates). Expressions integer/Bool constants, locals, checked unary/binary/conversion, nominal wrap/unwrap and exact Optional constructors; copy Store, Return, If, While and Match; exact checked Optional payload layout. Reject all other nodes: calls (including recursion/synthetic main), Print, String, general records/enums/Result, move/borrow/reference/arena/affine state, throw/try/finally, contracts, external effects and anything unsupported. This validator is conservative, not a general purity proof or termination proof.

Sealed checked handler generates an actual native function fragment through the ordinary Generator::function lowering, not a second handler evaluator. DB child retains its own trusted startup and exact seccomp. No ordinary app startup, IO or arena runtime fragment. On successful/missing response, construct existing native Optional ABI in aligned private stack two qwords (tag0 None and zero payload, tag1 Some and canonical payload at +8), pass aggregate pointer to ordinary native function that copies according to existing ABI. No pointer exposed to source. Native checked arithmetic trap exits70. Native canonical Bool result 1 => exit0, 0 => exit82. Malformed response/result width/Bool/protocol =>81. Other unsupported operations fail before connection.

## Transaction boundary and private broker

Same explicit optional libpq CLI and dedicated approved manifest, verified staged CA and host-only restricted password file as 0.25. Fixed exact one query via immutable in-memory checked schema and bound parameter, no raw SQL or DB authority in child. Child still verifies blocking directional FIFOs, closes extra descriptors, installs mandatory no_new_privs and exact seccomp; same fixed pipe-only permitted syscalls and bounded IPC. v2 request magic XEOQ0002 and response XEOR0002, same 48/56 bytes respectively and EOF, exact same plan-matching and canonical integer framing. v2 plan SHA-256 includes canonical v2 effective approved policy, complete checked schema, query/parameter/handler name and exact consumed source SHA-256, so any source change changes plan. v1 expectOne plan and wire semantics unchanged.

The broker requires exact request and EOF, and living child, before invoking 0.24 trusted libpq read. Confirmed read-only transaction completes before callback result delivered. Status0 committed one row -> Some(value), status1 committed zero rows -> None; status2 DB failure (including decode/cardinality/commit uncertainty) -> exit80 without executing handler. Native handler may accept or reject either Some or None, or trap on checked arithmetic. The host validates exit codes consistent with whether DB committed or failed; it does not evaluate or reproduce the user handler. Failure/false after a committed read does not undo that read. No write or retry is possible. Host reports only accepted/rejected present/absent and plan SHA (not raw row data). If handler does not terminate, parent 3-second post-reply deadline fails closed and kills/reaps child. Child response polling remains bounded; host synchronous libpq still lacks hard entire operation wall-time/memory limits. See [0.25](postgresql-native-assertion.md) and [0.24](postgresql-runtime.md) for trusted host assumptions and underlying TLS, typed decoding, role and rollback/commit checks.

## Remaining

Only one typed integer query, one literal parameter, one nonnull projected scalar and one native Bool callback; ordinary source check/build/run not DB app modes, no arbitrary helpers or general result return/variable binding from main. This profile advances real typed values from DB to ordinary Xeo computation. Next general typed read expressions, explicit typed DB effects, write transaction scope and ownership/rollback-only semantics, then pooling/RLS/outbox under actual adversarial tests. No universal SQL injection or database integrity proof; supported path separates SQL and bound values, and all production role/schema/invariants remain under explicit assumptions. See [actual 0.26 validation](../validation/milestone-0.26.md).

**0.27 status:** [Compiler-typed INSERT and atomic trusted-host write pair](postgresql-write-pair.md) supports exact approved two-INSERT transactions with tested rollback/uncertain outcomes. Native Xeo application write dispatch and general transaction capability remain unsupported. Existing read-only profiles unchanged.

**0.28 status:** [Explicit native source atomic transaction](postgresql-native-transaction.md) connects the closed two-INSERT scope to a separately approved writer broker, preserving actual DB outcome even if native receipt fails. Existing read apps remain separate; general owned transaction handles, dynamic operations, typed catches, pooling and tenant isolation not yet supported.
