# Runtime-checked verified two-row conservation (0.57 experimental)

The dedicated `transaction db verified conservation checked plan` and `[database.verified_conservation_checked_plan]` profile retains 0.56's exact checked-IR two-row mathematical conservation proof and strict same-row provenance. It additionally requires exactly two final direct same-row balance reads in debit/credit order, after both CAS updates and before final commit. These steps are explicit approved sealed lookup statements; no fallback or additional host SQL.

The compiler seals the old balance and version lookup positions, actual CAS step and exact bound SET/version parameter positions, admitted interval and known mathematical delta, and final readback step for each row. Canonical conservation-checked evidence plus exact source/schema/arguments/proof/plan approval are bound through dedicated v17 protocol and v11 canonical arguments.

The independent trusted broker checker operates on actual decoded typed PostgreSQL results and actual dynamic bind values:
- Observe each exact prior nonnegative balance and exact nominal UInt64 version.
- Before each real CAS, check the actual old balance belongs to its proved domain, compute old + delta in checked i128 and require representable UInt64; compare actual typed SET bind to the expected value and actual expected-version bind type and value to the retained actual nominal version.
- Mark a mutation applied only after the corresponding exact owned UPDATE succeeds. Require first CAS applied before the second.
- After both mutations, compare each actual decoded final balance with its independently calculated expected value and compare the old and final mathematical balance totals in u128, not UInt64.
- Require all steps and checker completeness after exact terminal frame and native EOF, before actual COMMIT.

A discrepancy consumes rollback first. Confirmed mismatch reports a distinct status96 (RuntimeConservationMismatch); unconfirmed rollback and lost receipts remain distinct. Existing excluded native gate78, CAS conflict95, constraint and serialization errors, and unknown commit outcome retain their meanings. Synthetic adversarial checker tests exercise malformed or wrong values, same-representation nominal mismatch, missing/repeated/early observations, wrong final balance even when sum preserved, incomplete completion and mathematical totals wider than UInt64. These are test-only synthetic inputs, not live fault injection or a new application escape hatch.

The [tracked example](../examples/postgresql_native_verified_conservation_checked/billing.xeo) explicitly reads old values and versions, performs the two native proved CAS mutations, then reads both actual new balances. This checker does not separately read back final versions; generated checked version increments remain enforced by the exact CAS model and runtime. The native code, trusted broker and PostgreSQL remain within the stated trust assumptions. No general live invariant theorem, arbitrary concurrent business correctness, automatic retry, raw SQL or external-effect guarantee.
