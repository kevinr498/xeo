# 0.33 experimental native typed read-to-write dataflow

The closed source-based mixed transaction uses the actual [owned serializable PostgreSQL lookup/INSERT](postgresql-mixed-transaction.md) from 0.32. An ordinary compiler-checked native function operates on the actual nominal integer returned by the database; the result becomes the dynamic final bound parameter, in the same transaction. The trusted host does not evaluate the function or substitute its own calculation.

```xeo
fn calculate(rate: Cents) -> Cents {
    return Cents(unwrap(rate) + unwrap(rate))
}
fn main() {
    transaction db {
        let rate = db.lookupRequired(obtain_rate, RateId("07070707-0707-0707-0707-070707070707"))
        let total = calculate(rate)
        db.insert(add_invoice, InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"), RateId("07070707-0707-0707-0707-070707070707"), total)
    }
}
```

See the complete [tracked source](../examples/postgresql_native_mixed/derived_invoice.xeo). This profile requires one sealed lookup and one sealed INSERT, one ordinary checked by-value pure function, and exactly the three ordered statements shown. Lookup projection and function argument must be the same integer or nominal integer type, and its result must exactly match the final INSERT argument. Other arguments are compiler-validated typed literals. The ordinary type checker and native IR/codegen enforce integer widths, checked arithmetic, explicit unwrap and nominal construction, and the closed pure subset; no ordinary arbitrary calls, database/network/IO effects, refs, resources, aggregates, contracts or native FFI. Source scope syntax not yet generalized.

## Capability and private wire protocol

`xeo db run SOURCE.xeo --ca FILE --secret-file FILE`, with optional libpq, requires a separately scoped physically bound [database.mixed] approval naming the exact lookup and INSERT, endpoint, role and CA hash. The compiler's digest includes actual consumed source, schema, calculation, static parameter values and logical types, target dynamic type, profile and approval policy, length framed where needed. No arbitrary SQL, metadata-supplied query or credentials enter the child.

The native Linux x86-64 statically linked child and trusted broker exchange exact ordered v6 phase frames: 56-byte `XEOQ0006` + digest + phase + value qword (nonzero permitted only for INSERT), 64-byte `XEOR0006` + digest + phase + status + value qword (actual value permitted only for lookup ACK). The native code validates the response, preserves canonical signed/unsigned width, runs its actual compiled ordinary function, checks output width, and supplies the computed qword only at INSERT phase. The host separately validates the actual typed lookup result, exact qword encoding and expected logical target, reconstructs only that sealed TypedValue, and uses parameterized libpq execution. Native BPF guards exact fd, pointer and lengths for fixed requests plus writable dynamic frame, read, poll, close and exit. No general filesystem/network/process access or raw SQL. Host/compiler/kernel/PostgreSQL remain trusted.

## Transaction and errors

Only ordered Begin, Lookup, Insert and final Commit are allowed. The trusted host owns the true PostgreSQL SERIALIZABLE READ WRITE transaction, and exact final request plus EOF/live child is required before the consuming commit. Phase ACK is not a commit. All owned-operation errors poison and dispose the connection. The native calculation traps on checked overflow; host only reports native arithmetic exit 70 after explicitly consuming an actually confirmed rollback, otherwise receipt/cleanup exit 89 with uncertainty. Child loss before COMMIT rolls back active scope; after actual commit dispatch, lost child receipt preserves the authoritative database outcome. No automatic retry. Terminal codes: 0 confirmed committed; 83 no dispatch; 84 Begin failure; 85 confirmed lookup error; 86 confirmed scope/insert error; 87 rollback unconfirmed; 88 CommitUnknown; 89 receipt/phase failure with independent authoritative diagnostic; 91 actual confirmed statement serialization failure; 92 required row absent confirmed rollback.

No claim that every business computation is correct, universal injection impossibility outside the supported interface, general dynamic query/transaction ownership syntax, pooling, RLS, outbox or production readiness. Synchronous libpq and native bounded phase polling are not a hard server execution deadline. See verified release evidence.
