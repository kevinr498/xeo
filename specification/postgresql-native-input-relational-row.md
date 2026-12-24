# Dynamic native relational row debit (0.64 experimental)

A distinct explicit `transaction db input relational row plan` and `[database.input_relational_row_plan]` profile permits exactly one dynamic same-row version CAS with a mandatory proved debit relation and additional independent runtime value validation. The source declares four typed external inputs: a nominal UUID invoice identifier, separate nominal UUID audit identifier, an amount UInt64 and String message. Only the approved integer amount becomes a native immutable slot; both identifiers and message remain host-only typed bound SQL data.

The strict shape is an optionality-free five-step transaction: first approved separate audit INSERT, direct primary-key lookup of actual stored UInt64 cents, direct version lookup, actual versioned CAS, then direct same-row final balance readback. The source uses the exact same host-only declared input index and nominal type as key in all observations and the CAS. No computed key, arbitrary query, additional business update, unrelated source row or table, or other authority is allowed. The imported amount and actual balance slot feed the exact proved relational function, whose actual output supplies the single SET assignment; the expected-version bind uses the direct prior version observation.

```xeo
fn debit(balance:UInt64,amount:UInt64)->UInt64
    requires balance>=amount && amount>0
    ensures result==balance-amount
{ return balance-amount }
```

The compiler requires the exact verified normalized affine debit form (coefficients [1,-1], constant zero) and exact full admitted debit domain, not merely a decorative relation. Distinct v23 wire and v17 arguments, and DB canonical proof v3 including row/field/typed key input index/observed slots/step/parameter mappings, bind exact structural source/schema/types/authorization. Actual external values, lengths or deterministic input content hashes do not enter public proof/plan artifacts.

The independent runtime checker retains the actual immutable prevalidated amount and key, actual decoded old balance and exact nominal version. Before CAS, it validates actual identifier/version/SET binds against those observed values and checked mathematical old−amount. After the mutation, it independently checks the final actual balance readback and requires complete state before commit. Existing exact live role, catalog and version-marker guards and single-row CAS remain in force. Final version is not independently read back in this slice; generated checked increment and exact CAS enforce it.

The native original precondition gate rejects insufficient or zero amount. A confirmed rollback before COMMIT may report status78; independent runtime mismatch has distinct affirmed status96 after rollback (unconfirmed rollback and unknown transaction outcomes remain separate). No automatic retry. The tracked [example](../examples/postgresql_native_input_relational_row/billing.xeo) has actual relational database read-to-native-to-CAS dataflow, not a calculation on an unrelated external balance.

Scope: one versioned ordinary debit transaction under explicit compiler, broker, TLS, PostgreSQL isolation and administrator assumptions. No arbitrary SQL, general application authorization, tenant/outbox, proof of native or DB implementation correctness, external writer behavior or global conservation across multiple rows. Actual live failures, rollback and runtime readback checks remain separately enforced properties.

The approved host input selects any row within the exact authorized ordinary table/key type; this does not implement end-user row ownership or authentication. The required separate audit INSERT is atomic with the mutation, but its business meaning or semantic association to the debit is not proved.
