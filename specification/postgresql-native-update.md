# Native ordered primary-key UPDATE (0.48)

The ordinary compiler-sealed UPDATE declarations of 0.47 now support actual native Xeo through a distinct update transaction profile. Example using the same typed model and named plans:

```xeo
fn double(cents: UInt64)->UInt64 {
    return cents+cents
}
fn main() {
    transaction db update plan {
        let initial = db.lookupRequired(obtain_invoice,InvoiceId("07070707-0707-0707-0707-070707070707"))
        let amount = double(initial)
        db.update(revise_invoice,InvoiceId("07070707-0707-0707-0707-070707070707"),amount)
        let saved = db.lookupRequired(obtain_invoice,InvoiceId("07070707-0707-0707-0707-070707070707"))
    }
}
```

The compiler resolves exactly 2–16 sealed operations containing at least one UPDATE and another Lookup or Insert (otherwise the profile is refused), statically checks exact nominal/underlying types, requires explicit named plan operations, and permits checked native integer computations and immutable prior-result slots. Static supported arguments remain literal; no dynamic UUID/text slots, arbitrary SQL, general dynamic query, branch-dependent transaction plan or outbox/tenant UPDATE. The underlying typed update constrains SET and exactly one primary-key equality; no PK edits.

Dedicated trusted manifest:

```toml
[security]
default = "deny"

[database.update_plan]
port = 55433
database = "approved_billing_db"
role = "approved_update_role"
ca_sha256 = "approved_CA_SHA256"
steps = ["lookup:obtain_invoice", "update:revise_invoice", "lookup:obtain_invoice"]
```

The optional broker executes `xeo db run SOURCE.xeo --ca CA.crt --secret-file PRIVATE_PASSWORD`. It binds exact compiler source/schema/argument/digest and approved endpoint/role/CA/order to a separate v10 canonical domain and v4 argument encoding (dedicated UPDATE kind), bounded XEOQ0010/XEOR0010 protocol, exact static/unused zero words, checked dynamic integer bind words and final exact COMMIT request+EOF. The previous v7/v8/v9 encoded arguments and assembly are unchanged. No native child credential, direct database connection, arbitrary executable SQL or dispatcher authority.

Trusted host resolves the exact ApprovedUpdatePlan, verifies actual restricted PostgreSQL role and exact SET-column UPDATE grant union; denies table-wide or PK/excess column UPDATE, update profile misuse and other ambient privileges. Existing deterministic actual table locks, live catalog/constraint/trigger shape guard, verified TLS and one owned SERIALIZABLE transaction are reused. The native update executes bound SQL with expected exact UPDATE1 and tuple count1; successful next lookup reads own committed-scope value, not a host calculation substitute.

Actual zero-row, unique/constraint and typed mismatch failures mark rollback-only and abort earlier work; actual serialization SQLSTATE40001 is separate; native trap/child loss before commit resolves rollback where confirmed. Ambiguous outcome remains distinct and no automatic write retry. Receipt confirms actual lookups, business inserts, updated rows and affected rows only after confirmed COMMIT. Unknown and unconfirmed outcomes must be reconciled, not treated as success or definite rollback.

No optimistic version predicate or automatic version increment yet, no native general UPDATE expressions, tenant/outbox-aware updates, unchecked SQL or production guarantee. See [0.47 host update](postgresql-update.md) and [native actual independent validation](../validation/milestone-0.48.md).
