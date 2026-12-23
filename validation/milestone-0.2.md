# Verified Xeo 0.2.0 numeric and nominal core — December 2026

The previous console-native security profile is retained. This is developmental evidence only, not a formal proof or production audit.

## What changed
- All eight integer widths, Int8/16/32/64 and UInt8/16/32/64; Int remains an alias of Int64. Operations use the declared widths and check overflow, zero division and explicit narrowing/signedness conversion. Direct literal formation may be contextually typed if in range; typed expressions cannot silently convert.
- Nominal distinct types use explicit constructors and unwrap. Identifiers backed by the same primitive are not interchangeable; nominal arithmetic and direct printing rejected. The native ABI preserves typed arguments and returns.
- No new external capabilities; prior imported stdout-only or exit-only kernel policy is retained. The executable still refuses unsupported manifests.

## Measurements and test evidence
- Exact Rust toolchain 1.100.1, GNU binutils; `cargo test --offline --locked` pass **19 test functions**. Includes 32 new static compile-failure cases, 5,380 correct native arithmetic/comparison results against mathematical oracles, 57 arithmetic traps, and 610 dynamic conversions (420 valid, 190 trapped) over all 64 pairs of integer widths. Old seccomp negative probes still pass.
- Separate black-box release CLI: **27/27 baseline checks and 45/45 new numeric/nominal checks**. All signed and unsigned widths, boundary trap cases, nominal mismatch, checked conversion and context distinctions checked.
- Hello: 8,640 bytes, native Linux x86-64, SHA-256 ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf. Nominal sample: 8,616 bytes, SHA-256 acd36da361ccdcd05715a8e61932c39be1bc9b8d90d91c548ce6a8e04850b3f9. Native output verified; no interpreter.
- Specification: [numeric and nominal semantics](../specification/numeric-nominal.md), [roadmap and status](../specification/roadmap.md).

Still unsupported: structs, enum/generic types, heap ownership/borrowing, checked recoverable exceptions, formal verification, secure web/database and other targets. Arithmetic errors are fatal (70); no claim that all properties are proven. Reproducible ELF result is tied to the tested toolchain.
