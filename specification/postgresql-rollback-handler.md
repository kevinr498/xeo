# Phase 0.29 — typed native rollback-before-catch

A narrow explicit rollback-catch bridge extends [0.28 native two-INSERT transactions](postgresql-native-transaction.md). A compiler-checked ordinary native Xeo handler receives the actual typed failure stage and allowlisted reason **only after PostgreSQL confirms rollback**. Unknown commit, unconfirmed rollback, no-dispatch connection/preflight errors, failed BEGIN and successful commit bypass the handler. Handling a rollback is not a successful commit. No general transaction handle, catch inside an active transaction, arbitrary query, retry, external side effect, pooling/RLS or production claim.

## Source scope and types

Closed schema/INSERT declarations unchanged. Exactly one ordinary rollback handler immediately before the terminal main; sole explicit try transaction db scope receives exactly two distinct, exact typed literal INSERT calls. Sole catch clause selects the handler by name. Example:

```xeo
fn onRollback(failure: DbRollback) -> Bool {
    match failure {
        First(reason) => { return false }
        Second(reason) => {
            match reason {
                Unique => { return false }
                ForeignKey => { return true }
                Check => { return false }
                NotNull => { return false }
                PermissionDenied => { return false }
                Other => { return false }
                AffectedRows => { return false }
            }
        }
    }
}
fn main() {
    try {
        transaction db {
            db.insert(add_customer, CustomerId("01010101-0101-0101-0101-010101010101"), String("example@example.invalid"))
            db.insert(add_invoice, InvoiceId("02020202-0202-0202-0202-020202020202"), CustomerId("99999999-9999-9999-9999-999999999999"), UInt64(15000), UInt8(42))
        }
    } catch DbRollback => onRollback
}
```

This grammar routes one actual confirmed transaction rollback to a native handler. It is not general catch/throw semantics, exception binding, catch blocks/handlers inside the transaction, or ability to retry or continue a partially failed transaction. No new operations outside transaction, any arbitrary user function call, dynamic query/parameters or in-scope catches. Reserved compiler-generated nominal types DbRollback and DbWriteReason cannot collide with schema names. DbRollback has exact First(reason:DbWriteReason) and Second(reason:DbWriteReason) variants, tagged 0 and 1. DbWriteReason closed unit variants tags0–6 Unique, ForeignKey, Check, NotNull, PermissionDenied, Other, AffectedRows. These explicitly map fixed allowlisted SQLSTATE and checked affected row failures from 0.27, not raw server text, no inference from strings. User handler cannot construct forged values of these enums.

Ordinary parser plus generic instance information, synthetic exact enum declarations, supported integer nominal declarations and synthetic Unit main. Ordinary specialization/semantic/type checking, exactly one by-value DbRollback argument -> Bool, no effects/generics/contracts/ref/exception signature. Exhaustive matching and native ordinary typed arithmetic/local/copy/branch/loop processing. Recursive closed IR whitelist of integer/Bool/integer nominal and exact two generated enums; checked scalar ops/conversions, copy local Store/Return/If/While/Match with exact bind payload type/offset, every branch including dead operands. Reject enum construction, arbitrary calls/recursion, IO/network/db, other aggregates/String/Result, refs/affine/arena, throw/try/finally, contracts and unsupported operations. Not a general purity or termination proof. Ordinary native function codegen fragment (not host evaluator), same sandboxed child with exact nested enum layout two qwords (stage tag and reason tag), aligned stack and direct native call with aggregate pointer copied by standard ABI; no source pointer. Bool canonical native return. Checked arithmetic trap possible; nonterminating handler watchdog.

## Separate writer grant and transaction boundary

Same explicit manifest database.writer exactly ordered checked INSERT names, endpoint, role and CA digest, optional libpq-enabled CLI db run. Same immutable approved pair, typed literal and UUID/String/size rules, no new credentials/network authority. Actual 0.27 trusted host executes one confirmed READ WRITE transaction after exact v4 native request with EOF and still-live child. It sends reason only for typed Statement errors returned after verified actual ROLLBACK; unconfirmed rollback/unknown COMMIT never fabricated as confirmed error. The handler cannot modify outcomes, access the database or retry; confirmed rollback remains a failed transaction. Source, plan and handler identity, checked schema/args and effective approved scope SHA use v4 distinct version, v3 semantics and old read modes unchanged.

## Native protocol and outcome

v4 request exactly40 bytes XEOQ0004 + raw32 plan SHA. v4 response exactly56 bytes XEOR0004 + same SHA32 + outcome qword + reason qword. Exact frame sizes, trailing EOF, fixed typed status0–6. Only status3/4 confirmed first/second rollback may carry reason0..6 and invoke handler; all other status must carry zero reason and bypass it. Child constructs exact two-qword DbRollback payload and calls ordinary native code fragment after validation. Status0 commit return0, 1 no dispatch83, 2 failed begin84, 5 unconfirmed rollback87, 6 unknown commit88 without handler. Confirmed rollback handler false original85/86, true90 (nonzero handled rollback, never commit), arithmetic trap70 still confirmed rollback. Malformed handler/protocol/setup fail closed. Broker only accepts actual handler exit70/90 for confirmed rollback, exact original outcome otherwise. It reports actual stage/reason and accepted/declined/trap status, not a new database success. Lost/malformed native receipt or watchdog after DB dispatch =>89, reports actual authoritative outcome and do not retry. No automatic retry. Native child cannot change host result, no exported raw data, host not evaluating handler. Exact same pipe-only seccomp, no app network/filesystem/exec authority, verified directional pipes, fixed 30s two response polls, broker 3s receipt/exit watchdog as before. Host sync libpq still no hard end-to-end deadline, no source secret detection or crash cleanup guarantee. See [measured evidence](../validation/milestone-0.29.md).

**0.30 status:** [Owned rollback-only trusted-host write transaction](postgresql-owned-transaction.md) is a separate move-only Rust handle that irreversibly rolls back and discards on any failed operation; caught errors cannot allow a later commit. The prior native source profile is fixed-scope, not yet a general ownership-managed source transaction or in-scope catch interface.
