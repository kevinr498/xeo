# Independent milestone acceptance

These checks exercise the actual `xeo` executable, not parser mocks. Run only on the supported Linux x86-64 target. The initial milestone is intentionally a safe subset, not completion of the requested language.

1. Build and test the Rust workspace with pinned Cargo.lock; run the installed CLI on a fresh `.xeo` program.
2. Check native ELF header, machine target, executable type, absence of dynamic interpreter/runtime dependencies, and inspect memory segment permissions. Measure bytes on disk and reproducible outputs from identical sources in distinct directories.
3. Verify arithmetic, inference, typed function calls, branches, loops, and stdout behavior on implemented constructs. Deliberately trigger overflow, a wrong argument type, missing return, invalid syntax, undeclared names, mutation of immutable values, and unauthorized/unsupported resource calls. Verify nonzero statuses and useful diagnostics, not merely exit 0.
4. Verify the actual sandbox initialization and runtime policy (including explicit architecture guard and non-fall-through error path), and run the same trusted prelude with negative syscall probes. Treat the inherited fd1 as an explicit host-provided output resource, not a guarantee that the host binds it safely. OS kernel/toolchain remain trusted.
5. Record only measured test results and known limitations. No general pointer/ownership/exception/formal verification, production HTTP, DB driver or migration semantics should be marked verified merely because unsupported syntax fails closed.
6. Serialize exact toolchain versions, hashes, executable size and test output. Deliver source, tests, examples, specifications and reproducible build instructions. The harness itself does not deploy or publish.
