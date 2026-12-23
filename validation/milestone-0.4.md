# Verified Xeo 0.4.0 tagged value enums — December 2026

This increment extends the native console bootstrap without adding external resource permissions.

- Declared nominal enums and explicit qualified constructors for unit and named payload variants. Finite copyable tagged layouts, a discriminant plus maximum flattened payload (eight qwords total); bounded depth, variants and frames. Inactive payload slots are zeroed. No exposed raw union, source-level pointer, or arbitrary tag access.
- Statement match is checked exhaustively. The scrutinee is evaluated once, each variant appears exactly once, typed binders enter only the matching arm, and a branch may ignore individual fields using the supported discard syntax. Mixed aggregate layouts are checked for cycles. Native invalid-tag trap tested via a controlled test harness.
- Rust suite **32/32 test functions** passed, with seven new enum/match tests including 50 compile-fail cases, max layout and variant cap checks, mixed nested native enum/struct ABI, recursively returned enums, single-evaluation semantics, zero-filled inactive payload on dirty stack and corrupted-tag SIGILL test. Prior arithmetic, conversion, struct and seccomp probes remain passing.
- Independent release CLI **118/118 checks** (27 baseline, 45 numeric, 21 structs, 25 enum/match); validates direct named payload construction, qualified/exhaustive matching, scope and exact type rejection, duplicate and invalid variants, mix/cycles, native copy/rebinding.
- Hello: 8,640-byte native ELF, SHA ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf. Enum example: 8,656 bytes SHA be47042ef1ad9fbd398e1a011aa6d579cea31c99cc37f60dfc7b51f466c17c09, prints 42 and Ada.

See [enum and matching semantics](../specification/enums-match.md). Generic types, generic Optional/Result, heap and real borrowing, typed exceptions, formal proofs, web/PostgreSQL, full capability security and other architecture targets are not yet implemented. No production audit claim.
