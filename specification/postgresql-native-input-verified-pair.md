# Verified paired external input (0.61 experimental)

The explicit ordinary `transaction db input verified pair plan` and `[database.input_verified_pair_plan]` profile allows exactly two distinct explicitly declared primitive integer input values into two immutable native slots. The manifest replaces the singular native_input item with an exact ordered pair, such as `native_inputs=["amount:UInt64","surcharge:UInt64"]`, while retaining the exact complete input signature, endpoint, database, role, CA and ordered SQL steps.

Host validation of the entire protected framed input file precedes credentials, child and database. The first native import is `let raw=input.amount`, then `let extra=input.surcharge`. Dedicated v21 wire and v15 canonical arguments bind both exact import definitions and approved dataflow. The ordinary initial request/ACK step0 carries one canonical integer; reserved phase256 has a separate zero request and checked ACK for the second integer before any database mutation. Both native widths and canonical signed/unsigned representations are checked, with phase/magic/fingerprint separation. No other inputs are exposed directly to native; UUID, String, Bool and other approved values remain host-only bound SQL data with zero native request words.

In the [complete tracked example](../examples/postgresql_native_input_verified_pair/billing.xeo), a native proved pure binary calculation consumes both imports and supplies its actual result to an audit INSERT after an earlier invoice insert and actual lookup.

```xeo
fn sum(x: UInt64,y: UInt64) -> UInt64
    requires x <= 9223372036854775807 && y <= 9223372036854775807
    ensures result == x+y
{ return x+y }
```

The mandatory verifier establishes the checked typed-IR function over its exact admitted domain before codegen. Both parameters' original native preconditions are checked before executing the function body; exclusion of either may report status78 only after actual confirmed rollback of any prior transaction writes. Other arithmetic/SQL/uncertain outcomes remain separate; no automatic retry. Offline verify-plan and actual broker derive identical structural source-bound proof evidence without exposing runtime input values, lengths or hashes. No raw SQL, dynamic identifiers, verified tenant/version/outbox profile or arbitrary external effects.

The proof is conditional on admitted integer inputs, and the actual database rollback is a separately enforced property. It is not a proof of arbitrary live data, user authorization, concurrent business invariants, or native compiler/DB correctness.
