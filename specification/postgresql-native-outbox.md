# Native typed ordered outbox producer (0.46)

The ordinary marked outbox and optional delivery-ledger schemas now support a dedicated native Xeo transaction profile. This is a producer-only capability; the native application cannot claim delivery leases or perform external effects.

```xeo
fn double(cents: UInt64)->UInt64 {
    return cents+cents
}
fn main() {
    transaction db outbox plan {
        db.insert(add_invoice,InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"),UInt64(42))
        let billed=db.lookupRequired(obtain_invoice,InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"))
        let total=double(billed)
        db.insert(add_invoice,InvoiceId("0c0c0c0c-0c0c-0c0c-0c0c-0c0c0c0c0c0c"),total)
        db.enqueue(publish_invoice,EventId("15151515-1515-1515-1515-151515151515"),EventKey("1f1f1f1f-1f1f-1f1f-1f1f-1f1f1f1f1f1f"),String("invoice.created"),String("invoice created"))
    }
}
```

The compiler resolves the exact closed 2–16 sealed steps and permits at least one business INSERT, optional earlier required typed lookups and checked pure integer slot calculations, and exactly one standalone final enqueue as the final action. No later action, no branch-dependent write plan, no arbitrary SQL string, no dynamic identifier or additional enqueue. The event UUID/key must be exactly their distinct nominal types, and the four event fields use static typed literal UUID/text arguments. Dynamic integer business calculation uses the established native ordered plan machinery; dynamic string or UUID payload computation is not supported in this slice.

## Separate native authority

Use the optional trusted libpq broker with a dedicated approval manifest:

```toml
[security]
default = "deny"

[database.outbox_plan]
port = 55433
database = "approved_billing_db"
role = "approved_producer"
ca_sha256 = "approved_CA_sha256"
steps = ["insert:add_invoice", "lookup:obtain_invoice", "insert:add_invoice", "enqueue:publish_invoice"]
```

Run `xeo db run SOURCE.xeo --ca CA.crt --secret-file PRIVATE_PASSWORD`. The exact source, schema, manifest endpoint/role/CA hash, plan order, typed arguments and compiled native ELF are verified and bound to a dedicated v9 domain. No fallback to ordinary, tenant or dispatcher approval, no ambient credentials or network in the sandboxed native child. Wire profile XEOQ0009/XEOR0009 retains bounded fixed request/reply size with a dedicated argument kind and exact zeroed static/unused words. The broker resolves approved sealed SQL itself, binds all data and uses the already implemented owned serialized outbox host engine, with actual live exact table/catalog/lock/permission checks. Outbox delivery opted-in v8 schema can produce events under the same producer gate with no ledger authority or dispatch calls; v7 outbox schema is refused when a live reserved delivery ledger is present. Prior v7/v8 ordinary/tenant native assembly and argument encodings remain unchanged.

The native process must complete all exact steps, send final commit request and close its protocol output before the broker dispatches COMMIT. Duplicate event/key produces typed Enqueue Unique and confirmed rollback, including prior business writes, not success; failed earlier statements or native traps also roll back before completion. Actual receipt includes separate business insert/enqueue counts only for confirmed commit. An uncertain or unconfirmed transaction outcome is never claimed as success or rollback; loss of native receipt after known database outcome remains separately reported.

No general dynamic outbox payload, arbitrary transaction API, tenant outbox, automatic migration or native external dispatch. Actual delivery claim/ack remains separate trusted host capability. Host storage and trusted stable PostgreSQL administration assumptions continue. No universal exactly-once delivery or production security guarantee.

See [native actual validation](../validation/milestone-0.46.md), [outbox host scope](postgresql-outbox.md) and [delivery ledger](postgresql-outbox-delivery.md).
