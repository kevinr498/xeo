# Verified native two-row conservation (0.56 experimental)

An explicit `transaction db verified conservation plan`, with dedicated `[database.verified_conservation_plan]`, inherits the strict row provenance and guarded version CAS of 0.55. A plan has exactly two distinct static canonical rows of the same physical version-marked table and one shared nonnullable primitive UInt64 balance field. Exactly four direct observations (old balance and version of each row) precede both writes. The ordered action shape is first debit calculation and its exact CAS, then credit calculation and its exact CAS; an optional first approved INSERT into a separate physical audit table is the only other allowed mutation. No additional business reads, writes, calc chains or ambient authority.

The two one-input verified functions have independent nonempty admitted input intervals. Both calculations must return the exact assigned field result proven by the normal checked typed-IR affine verifier, preserving every checked intermediate and return width before composition. The compiler obtains the actual normalized affine return forms of those same checked functions (not their source text or only their individual `ensures` declarations).

```text
newA = 1 * oldA - d
newB = 1 * oldB + d
d > 0
(newA + newB) - (oldA + oldB) = 0
```

The checked mathematical model uses i128 coefficients, constants and extrema: requires exact unit coefficients, strictly opposite nonzero deltas, and exact zero minimum and maximum sum difference over the independent admitted domains. It does not add balances in native UInt64 because their combined mathematical total can exceed its maximum. Nonnegative individually representable outputs follow from the actual checked function proofs. Individually correct functions with unequal deltas are refused.

The complete [tracked example](../examples/postgresql_native_verified_conservation/billing.xeo) debits ten and credits ten; the credit bound rejects overflow. The distinct XEOQ/R0016 protocol and v10 argument domain bind canonical calculation, strict row and conservation evidence to exact source/schema, order, endpoint, role, CA and arguments. A successful first CAS must be acknowledged before the native credit computation executes. The second precondition can therefore fail after a real first mutation; only a confirmed whole-transaction rollback may report its confirmed status. No automatic retry, hidden extra statements or arbitrary effects.

The mathematical model establishes conservation **for all admitted old values in this bounded two-row program**. Its application to live state requires the trusted compiler/backend/broker, exact canonical observed row and snapshot semantics, exact bound values, correct PostgreSQL engine and configured serializable isolation, exact live schema/role/marker/constraints, no bypass by privileged external writers during the modeled execution, successful single-row statements, and confirmed commit. A failed or ambiguous commit is not a proof of persistence. Actual integration tests separately validate rollback, isolation behavior and live outcomes. This is not a universal proof of SQL engine correctness, arbitrary transfer programs, general concurrent invariants or database administration.
