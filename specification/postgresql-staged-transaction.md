# 0.31 experimental native staged transaction and inner rollback catch

This narrow source profile connects the [0.30 owned host transaction](postgresql-owned-transaction.md) to explicitly ordered native Xeo phases. It does not expose a general transaction object or general typed query execution.

```xeo
fn main() {
    transaction db {
        db.insert(add_customer, CustomerId("01010101-0101-0101-0101-010101010101"), String("customer"));
        try {
            db.insert(add_invoice, InvoiceId("02020202-0202-0202-0202-020202020202"), CustomerId("01010101-0101-0101-0101-010101010101"), UInt64(100), UInt8(1));
        } catch DbRollback => onRollback
    }
}
```

Require the same typed schema, exactly two distinct approved INSERT plans in exact manifest order and canonical literal arguments as 0.28; the one ordinary native `onRollback(failure: DbRollback) -> Bool` handler is restricted to the checked pure subset of 0.29. Catch covers only the second statement. No general source transaction leases, application-defined callbacks, arbitrary branching or dynamic parameters, raw SQL, retries, additional operations, or external effects. See the complete [example](../examples/postgresql_native_staged/inner_catch.xeo).

## Enforced state
- The native child requests Begin, First, Second, then Commit in a healthy scope. Each receives a phase acknowledgment, not a commit receipt. The trusted host owns one actual approved PostgreSQL write transaction; it uses `begin_write` and `insert_next` exactly when permitted. It must receive the exact final Commit frame and EOF before invoking the consuming host commit.
- The second actual statement failure permanently poisons the host handle, attempts rollback and discards the connection before returning. Only an original typed second-stage statement failure with confirmed rollback is delivered to the pure native inner handler. The first statement, connection/begin failures, uncertain rollback, and commit failure do not enter this catch.
- If the native handler returns true, the child requests scope Commit. The trusted host **actually invokes** the consuming poisoned handle's `commit()` and requires the identical original typed `RollbackOnly` with Confirmed certainty. This sends no SQL COMMIT; status 90 (nonzero) reports the handled rollback and refused scope commit. False requests Rollback, consumes the same sticky failed handle and reports 86. The handler cannot restore the connection or permit partial data to commit.
- Invalid phase, malformed or lost IPC, or failed child before final commit causes explicit rollback of a healthy handle (or resolution of the sticky failed handle); distinguish confirmed rollback and unconfirmed cleanup. If a commit has already been dispatched, native receipt loss never changes authoritative database outcome and must not imply safe retry. A checked arithmetic trap in the allowed handler after confirmed rollback exits 70; other failed receipts exit 89.

## Private protocol and authority

The compiler's frozen source/schema/arguments/approval/handler plan digest is bound to version 5. The child emits 48-byte `XEOQ0005` + 32-byte digest + little-endian phase qword: Begin=0, First=1, Second=2, Commit=3, Rollback=4. Replies are 64 bytes: `XEOR0005` + digest + phase + status + allowlisted reason qword. Exact expected phase and frame size, terminal EOF and child process state are checked. Phase ACK 7 is not a committed outcome; terminal status 8 is refused poisoned commit, 9 resolved sticky rollback, 10 second non-statement failure bypass. Prior statuses 0–6 preserve prior outcome categories. The native child is a static Linux x86-64 ELF with fixed pipe-only seccomp and no SQL text, arbitrary filesystem/network authority or credentials. Host authority is separately approved, exact writer policy; PostgreSQL operations use verified TLS and typed extended-query binding. The host and libpq remain trusted; the synchronous driver is not a hard database execution deadline or network resource bound. The ordinary CLI without optional libpq remains offline-only. Neither arbitrary SQL nor unrestricted native FFI exists through this interface.

This is experimental evidence for the eventual owned language transaction and rollback-only semantics, not a complete PostgreSQL ORM, a proof of universal SQL safety or production readiness. No pooling, concurrent transaction handling, general serializable operations, migration roles, RLS generation or transactional outbox yet.
