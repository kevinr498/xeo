# Native verified external input (0.60 experimental)

A dedicated `transaction db input verified plan` and `[database.input_verified_plan]` profile composes the 0.59 single native external primitive integer with a mandatory verified pure function. The exact ordered input declarations and selected `native_input="amount:UInt64"`, approved steps, role, endpoint and CA must match. Protected framed input file parsing and canonical typed step0 ACK preserve the 0.58/0.59 trust boundary; only one approved primitive integer reaches immutable native slot0. Other inputs remain exact host-only parameter data. Ordinary Lookup and INSERT only, no tenant, versioned mutation, outbox or dynamic SQL.

```xeo
fn double(x:UInt64)->UInt64
    requires x<=9223372036854775807
    ensures result==x+x
{
    return x+x
}
```

All declared used calculation functions must be exactly typed unary primitive integer functions with a mandatory supported verified postcondition and optional proved precondition. The actual imported value must directly feed a calculation whose result is used in a sealed INSERT. The same checked typed IR is proved and lowered to actual native code, not evaluated in a host substitute. Unchecked, false, empty-domain and unsupported proof obligations are refused. This models the admitted integer transform, not arbitrary application invariants.

The offline `xeo db verify-plan SOURCE.xeo` prints canonical exact source-bound proof evidence without requiring runtime input or connecting to PostgreSQL. The dedicated v20 request/response protocol and v14 arguments bind exact schema, source, input signature, imported input slot, checked evidence and approved statement plan; no input content/length/hash is persisted or printed as part of that evidence. Runtime values retain the protected host and private native pipe boundaries documented in 0.58 and 0.59.

The [tracked example](../examples/postgresql_native_input_verified/billing.xeo) inserts an invoice, performs actual approved read-own-write lookup and computes the native verified audit amount from the imported integer. A value exceeding the proved domain is rejected at the native function entry gate. Only a confirmed rollback before COMMIT can report status78; prior writes and any audit mutation are rolled back. No silent retry. Confirmed ordinary arithmetic failures, other SQL failures and unknown outcomes remain distinct.

The proof describes the checked typed-IR function over its admitted values; it is not proof of general external authorization, compiler/native backend/DB correctness, concurrent business invariants or secrecy of all memory copies. The external data is parameter data, never executable SQL or an authority selector.
