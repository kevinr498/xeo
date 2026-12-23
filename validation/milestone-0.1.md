# Verified Xeo 0.1.0 console bootstrap — 23 December 2026

This is a tested developmental milestone, not production security certification.

## Exact outcome

- Linux x86-64 cloud host; Rust 1.100.1 (20ddd0171 2026-11-25), GNU assembler/linker, zero external Cargo dependencies.
- `cargo test --offline --locked`: **14/14 Rust test functions** passed, comprising source-language positives/negatives, actual native runs, overflow/fatal arithmetic, sandbox restrictions, startup failure, CLI and reproducibility.
- Separate black-box `validation/acceptance.py`: **27/27 checks** passed on the release CLI, covering native execution and UTF-8, nested calls, six-argument ABI, lazy boolean operators, checked overflow, 11 invalid-program cases, unsupported manifest refusal, no-capability main, reproducible native ELF, and four executable-bound reports.
- Hello World: **8,640 bytes**, static, stripped ELF, no interpreter/dynamic dependencies; output `Hello, Xeo!` and exit 0. SHA-256 `c599ba75714d97e1dffb974fc8f5f30d2596c2b262fdeb28f871109488da25d9`. Separate read-only and RX code segments; writable non-executable stack. Reproducible from identical source in separate temp directories.
- Release compiler CLI: 469,392 bytes; xeoc: 469,616 bytes on this toolchain. These development binaries are not the same as generated standalone applications.
- Real generated startup policy + isolated test-only probes: SIGSYS on socket, openat, getpid, x32-tagged syscall, write fd2, high fd bits, unauthorized write fd1 without std.io. Deliberately invalid setup returns 125 before application output. These tests show kernel enforcement for this profile; they do not prove absence of all possible vulnerabilities.

## Boundaries

No general heap/borrow checker, exception syntax/typed effects, manifest-defined network/file permissions, SMT verification, secret flow proof, concurrent task system, web/DB stack, package manager or other target support is implemented. No audited production guarantee, full native optimization backend, or comparative benchmark claim is made. Caller must manage CPU/memory limits and trusted stdout binding; seccomp is not a general-purpose path/hostname enforcement mechanism.

The reviewed native runtime is deliberately tiny. Executable SHA binds reports by content; unsigned reports are descriptive, never a source of permission. Full specification and feature matrix explicitly separate these limits from intended design.
