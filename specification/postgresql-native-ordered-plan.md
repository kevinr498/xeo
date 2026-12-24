# 0.35 generalized native ordered transaction plan

The compiler accepts a specific linear native transaction grammar that uses the [0.34 generalized owned PostgreSQL runtime](postgresql-transaction-plan.md), rather than adding another fixed pair. The explicit `transaction db plan` discriminator keeps earlier profiles unchanged. For instance:

```xeo
fn double(rate: Cents) -> Cents {
    return Cents(unwrap(rate) + unwrap(rate))
}
fn main() {
    transaction db plan {
        let rate = db.lookupRequired(obtain_rate, RateId("07070707-0707-0707-0707-070707070707"))
        let total = double(rate)
        db.insert(add_invoice, InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"), RateId("07070707-0707-0707-0707-070707070707"), total)
        let billed = db.lookupRequired(obtain_invoice, InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"))
        let journal = double(billed)
        db.insert(add_journal, JournalId("0c0c0c0c-0c0c-0c0c-0c0c-0c0c0c0c0c0c"), InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"), journal)
        let saved = db.lookupRequired(obtain_journal, JournalId("0c0c0c0c-0c0c-0c0c-0c0c-0c0c0c0c0c0c"))
    }
}
```

The complete [tracked source](../examples/postgresql_native_plan/ledger.xeo) has the sealed v4 schema and lookup/INSERT declarations. 2–16 DB operations including both kinds, 32 total ordered actions, up to four independent ordinary pure scalar calculation functions (each declared one must be used). Exact static nominal and integer slot typing, immutable defined-before-use names, no reassignment, general scope branching or arbitrary function effects. Closed ordinary checked functions may contain supported scalar control and arithmetic; no calls between helpers, IO, DB, references/resources or unchecked casts. Static literals preserve prior typed validation, dynamic integer or nominal integer arguments can be placed at any position, including later lookup keys, and any previously defined exact slot can be reused. Results are integer/nominal integer scalar values only. No dynamic UUID or string in this profile. The source-to-native compiler builds a typed immutable linear action graph, shared native machine-code generator emits the actual separate helper functions, and the host never evaluates their calculations.

## Approval and protocol

Run through `xeo db run SOURCE.xeo --ca FILE --secret-file FILE` with optional libpq and strict physically scoped `[database.plan]` containing port/database/role/ca_sha256 and single literal exact ordered list such as:

```toml
steps=["lookup:obtain_rate","insert:add_invoice","lookup:obtain_invoice","insert:add_journal","lookup:obtain_journal"]
```

No ambient permissions, no caller-chosen arbitrary source operation names at runtime. Exact captured source, schema, configuration and canonically serialized steps/action/slot/calc/literal types and bytes/dynamic indices enter the v7 plan digest. Actual live values are not prescanned into the digest; they flow from native typed slots. Legacy approvals cannot grant this profile.

Native child requests 176 bytes: `XEOQ0007`, digest, step index, 16 little-endian qwords. Step 0 begins, step 1…N executes one exact approved operation, step N+1 is explicit final commit. Only dynamic argument positions carry data; static and unused words must be zero. The compiler-generated child clears the writable fixed request region on every phase. The reply is 64 bytes: `XEOR0007`, digest, step, status, word; actual canonical integer value only on a successful lookup phase acknowledgment. Both native side and trusted host validate frame identity/order, canonical sign/width, exact dynamic slot types inferred from the sealed compiler plan, and forbid unexpected bytes/early EOF. Fixed scratch pointer/width/fd and response/poll/close/exit syscall seccomp protects the standalone static Linux x86-64 process; no raw SQL, credentials or network authority reaches it.

The broker uses one actual `OwnedTransactionPlan` with exact next Lookup/Insert and checked typed parameter binding. Native value slots are computed in actual native code; lookup sees same-transaction uncommitted rows through PostgreSQL. Exact terminal all-zero frame and EOF with live child required before commit. All transaction operation errors retain real step-indexed failure and rollback certainty, no replay. EOF plus confirmed native trap70 triggers actual consuming rollback even after prior writes; status70 only if rollback confirmed. Other invalid/failed phases before commit explicitly resolve rollback or preserve uncertainty, status89; after actual commit dispatch receipt failures preserve authoritative result. Actual statement SQLSTATE40001 + confirmed rollback status91; missing row92; connect83/begin84, lookup85/insert/scope86, rollback unconfirmed87, commit unknown88. Confirmed success0 only after actual PostgreSQL commit and validated receipt.

This is a generalized bounded linear native source plan, not arbitrary transaction control flow, complete database types/effects, proof of business correctness, cross-tenant isolation, native async/pooling, migrations, or outbox. Synchronous libpq and trusted compiler/host/PostgreSQL/kernel assumptions still apply.
