# Xeo 0.74 experimental managed graph collector
Reviewed core exact commit b949a9cbe654817f588eef3fb54c87d9a0dfbe10. Local native profile; no production deployment.

- 259 default regression tests, 122 optional CLI tests, 28 optional host runtime tests passed. 106 live DB tests ignored in this feature regression and covered separately by the cumulative PostgreSQL gate. Initial loopback connection reset did not recur in the full sequential retry.
- Independent 38/38 native CLI acceptance passed both debug and release compiler builds, including 8 seeded differential 85-step managed-graph models, actual pressure, cycle, capacity, alias and edge retention, and typed capability/escape rejection. Release compiler SHA-256: f2ef6df1f601a2e3139fd667b36e6dc9b15389e538e8674726675a0b3c2c9064.
- Independent source review cleared the bounded profile with the documented private internal native helper ABI. Real kernel test-only probes validate stale generations, malformed edges, invalid handles and post-sandbox memory syscall denial.
- Previous 44 database artifact/argument+ASM comparisons and 34 ordinary ASM/actual ELF comparisons were byte-identical (17 executable pairs).
- Packaging fix for 0.73 acceptance script supports both standard --compiler/--report and positional invocation, without any compiler logic change.

This is an optional bounded concrete graph tracing collector and not a general-purpose garbage-collected language or proof of memory safety.
