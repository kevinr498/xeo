# 0.38 native tenant-authorized ordered transaction plan

Xeo's bounded generalized [native ordered plan](postgresql-native-ordered-plan.md) can now compile a dedicated native tenant scope on the [actual tenant-approved catalog-verified runtime](postgresql-tenant-runtime.md). There is an explicit source discriminator and mandatory reserved authority marker:

```xeo
fn double(cents: UInt64) -> UInt64 {
    return cents + cents
}
fn main() {
    transaction db tenant plan {
        let seed = db.lookupRequired(find_invoice, authorizedTenant, InvoiceId("09090909-0909-0909-0909-090909090909"))
        let total = double(seed)
        db.insert(add_invoice, authorizedTenant, InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"), CustomerId("07070707-0707-0707-0707-070707070707"), total)
        let saved = db.lookupRequired(find_invoice, authorizedTenant, InvoiceId("0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"))
    }
}
```

The complete [tracked source](../examples/postgresql_native_tenant/derived_invoice.xeo) contains the separate sealed tenant plans. The compiler requires the exact bare `authorizedTenant` marker at the tenant parameter position of each approved lookup and INSERT, nowhere else; a literal tenant UUID or dynamic slot is forbidden there, and the marker cannot be redefined. Other arguments remain exact typed literals or previous immutable checked integer/nominal slots; native pure ordinary scalar calculations and bounded order (2–16 mixed DB steps, up to32 actions and up to4 functions) remain as in 0.35. The source cannot obtain a new tenant capability or choose the role, SQL or GUC.

## Trusted deployment authorization

With optional libpq, `xeo db run SOURCE.xeo --ca FILE --secret-file FILE` requires exact physically scoped manifest `[database.tenant_plan]` with port/database/CA hash, canonical lowercase hyphenated UUID `tenant_id`, and exact ordered plan list. No role override or generic approval conversion. The manifest is trusted deployment configuration asserting already authorized tenant identity, not authentication or end-user permission establishment. The broker derives actual PostgreSQL role and obtains the real catalog-verified tenant transaction; it injects the authorized canonical UUID as the correctly typed bound parameter at compiler-sealed marker locations. It independently revalidates tenant bindings through the runtime. Source/native process does not supply the UUID, choose the role, or receive credentials.

V8 is an exact distinct digest/wire domain bound to source, typed plan/authority tags, schema, endpoint/CA and tenant identity/derived role. The same bounded 176-byte request and 64-byte reply layout is reused with XEOQ0008/XEOR0008; only actual dynamic integer slot positions may carry data. Literal, authority and unused slots must be zero; the trusted host supplies literal and tenant values. Native child sees only plan digest, fixed frames and actual typed lookup results, no host-supplied plaintext tenant UUID argument. A digest is not itself a confidentiality proof. Fixed BPF fd/pointer/length checks, phase/EOF and canonical value validation remain. Ordinary v7 native plan behavior and generated ELF remain unchanged.

Before any application operation, the real tenant runtime checks live PostgreSQL17 schema, role, effective grants, RLS policies, composite constraints, indexes and internal FK triggers. Catalog rejection with confirmed rollback is status93, unconfirmed rollback remains87. The runtime also preserves typed TenantMismatch (94 when confirmed) should a binding mismatch be encountered; valid compiler-injected authority does not expose a source path to request this. No further work on a failed scope. Native checked trap or missing validation after earlier mutation triggers consuming rollback, and commit only on exact final frame/EOF after ordered success. Actual statement serialization failure and uncertain commit statuses remain distinct; receipt loss never asserts rollback over an actual known committed outcome. No automatic retry.

The profile does not yet implement user authentication, arbitrary tenant administration, runtime-selectable tenant role, broad same-process pooling, arbitrary SQL, general data types/control flow, proof against malicious privileged server/admin or historical bypass, or production certification. Tenant catalog checks guard against preexisting supported drift under stable trusted admin assumptions; broader capabilities remain planned.
