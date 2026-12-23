# Verified Xeo 0.5.0 typed Optional and Result — December 2026

Experimental Linux x86-64 native console compiler. No additional external capabilities were enabled.

- Built-in closed `Optional<T>` (Some/None) and `Result<T,E>` (Ok/Err), explicit type arguments and named typed construction. Instantiated identities are checked, including canonical Int/Int64 aliases and nested arguments. No null, general unchecked conversion, or direct payload access. Exhaustive match controls extraction; typed values remain finite, copied and recursively layout-checked.
- Rust locked suite **36/36 test functions** passed, including four new functions with 57 rejection cases, layout/deep syntax checks, nested nominal and aggregate recursion/copy/returns, one-time evaluation, initialized inactive payload and controlled invalid tag tests; all numeric/struct/enum and seccomp regressions retained.
- Independent locked release CLI **145/145** checks: 27 baseline, 45 numeric, 21 structs, 25 enums, 27 Optional/Result. Actual constructors, canonical alias and angle token adjacency, typed qualifiers, nested and nominal types, by-value calls, rebind isolation, no null, wrong generic arity or identity, nonexhaustive and wrong payload, cyclic/oversized layouts.
- Hello static ELF 8,640 bytes SHA ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf. Optional/Result sample native ELF 8,656 bytes SHA 1bb74f5ee9cb96625768c7639e18a80174b65e2c791a977b52962b9b82e1c99e; outputs 42 and Ada.
- [Exact Optional/Result semantics](../specification/optional-result.md).

No general user-defined generics, native typed exceptions, full resource ownership/borrow analysis, secure web/database or solver proofs yet. Result values are not an implementation of exception effect tracking. This is not a production security audit.
