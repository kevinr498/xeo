# Native optimistic version CAS profile (0.50)

A dedicated native version transaction profile extends the sealed versioned UPDATE model of 0.49 through the existing secure ordered broker:

```xeo
fn main() {
    transaction db version plan {
        let expected=db.lookupRequired(obtain_version,InvoiceId("07070707-0707-0707-0707-070707070707"))
        db.update(revise_invoice,InvoiceId("07070707-0707-0707-0707-070707070707"),expected,UInt64(84))
        let current=db.lookupRequired(obtain_version,InvoiceId("07070707-0707-0707-0707-070707070707"))
    }
}
```

The ordinary version-bearing model must declare its exact distinct UInt64 `@version` field and compiler-sealed compare-and-increment update declaration. Native operations use 2–16 exact approved sealed Lookup/Insert/Update steps, at least one version-aware Update and another operation. A prior exact nominal version integer result slot or typed literal can supply expected version; the generated new version is never supplied by application code. Static UUID and exact typed integer business arguments remain supported. No arbitrary SQL/identifiers, blind version assignment, outbox/tenant/native unmarked update fallback, general dynamic payload or branch-dependent update sequencing.

Distinct manifest:

```toml
[security]
default = "deny"

[database.version_plan]
port = 55433
database = "approved_billing_db"
role = "approved_version_role"
ca_sha256 = "approved_CA_SHA256"
steps = ["lookup:obtain_version", "update:revise_invoice", "lookup:obtain_version"]
```

Use optional broker `xeo db run SOURCE.xeo --ca CA.crt --secret-file PRIVATE_PASSWORD`. Exact compiled schema, source, typed plan arguments, role, endpoint, CA and ordered step approvals are cryptographically bound to v11 distinct broker domain and v5 canonical arguments. XEOQ0011/XEOR0011 bounded canonical fixed messages, exact zero unused/static words and native sandbox remain. Prior v7/v8/v9/v10 protocol argument bytes and assembly generation unchanged. Child has no database credentials or raw SQL/network authority.

The trusted broker derives the versioned profile from the sealed schema, validates dedicated approval and actual live persisted marker, exact column grant union (SET and version increment), exact target catalog/locks and verified TLS PostgreSQL17 through existing owned update engine. Compiler-generated exact increment and width CHECK preserve checked numeric behavior. Ordinary unmarked native v10 plan targeting actual version marker is refused before work.

Final native commit occurs only after exact ordered sealed steps, final frame and EOF. Actual version-or-missing zero-row conflict reported as typed VersionConflictOrMissing/status95 only after confirmed rollback, distinct from width CHECK failure (86), SQLSTATE40001 (91), unconfirmed rollback (87), ambiguous commit (88) and loss of native receipt (89). No retries or assumption a conflict specifically denotes stale rather than missing. Actual one-row successful CAS required; committed receipt only after exact confirmed COMMIT; subsequent same-scope typed lookup reads actual updated version.

No versioned-model insert, tenant or outbox-aware version updates, general optimistic concurrency proof, direct raw SQL, automatic retries or automatic production schema changes. This verifies bounded source/host execution paths under trusted stable administration, not a proof of global monotonicity against privileged DB writers. See [0.49 host CAS](postgresql-version.md) and [actual native gate](../validation/milestone-0.50.md).
