# Two-input verified native PostgreSQL plans (0.53 experimental)

Extends the bounded 0.52 `transaction db verified plan` profile. Each used calculation may have one or two exact primitive integer parameters and a primitive integer result, mandatory checked `ensures` and optional proved `requires`. Arguments are the previously defined immutable typed lookup or calculation slots, not unsupported arbitrary expressions or dynamically typed values. The compiler validates both arity and ordered exact signedness/width. Aliasing the same prior slot twice does not weaken verification of the entire supported admitted box.

```xeo
fn sum(first:UInt64,second:UInt64)->UInt64
    requires first<=9223372036854775807 && second<=9223372036854775807
    ensures result==first+second
{
    return first+second
}
```

The existing finite or supported exact affine verifier must prove the same native function IR. A two-operand affine requires predicate may restrict each independent parameter to its exact admitted interval; relational or arbitrary predicates remain unsupported. The callee entry checks both preconditions before executing the body. The exact native x86-64 call loads the first and second typed slots into the fixed native ABI operand registers.

A plan containing a two-argument calculation selects distinct v13 request/response magic, canonical argument v7 encoding and plan domain. Canonical arguments record both input slots (or an unambiguous one-argument sentinel in a mixed plan). Source, schema, proof, arguments, exact steps, approved endpoint, role and CA remain bound to the plan digest. Single-input verified plans retain v12/v6 encoding and code generation. The approval syntax and database capability scope do not expand.

The tracked [full pair example](../examples/postgresql_native_verified_pair/billing.xeo) inserts an invoice, reads two rates in the same actual approved transaction, computes the verified sum, and inserts a second invoice. An excluded operand triggers the permitted native gate exit 78; the broker must confirm rollback before reporting that status. No partial result or automatic retry.

This proves the bounded calculation only, not that input values from PostgreSQL are admitted, general financial conservation, external writers or concurrent actor relationships, compiler/backend correctness, or the database schema and server itself. Verify these separately. General transaction invariants and automatic retry policies remain planned.
