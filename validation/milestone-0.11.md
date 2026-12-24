# Verified Xeo 0.11.0 native typed recoverable exceptions — December 2026

Experimental Linux x86-64 native console compiler. No new security capabilities.

- Explicit nominal scalar errors, throws, throw, try and typed catch. Static exact effect checking, declared upper bounds, rejection of impossible duplicate handlers and undeclared propagation; native tagged control flow restores partial operand and argument stack, no side-effect replay. Fatal integrity/arithmetic traps remain fatal. Generic concrete error substitution, scalar/Unit throwing returns, copy-only aggregate args and fully handled aggregate returns. Whole-source exception mode excludes affine/arena/ref combinations pending exceptional cleanup; finally unsupported.
- Locked Rust suite **61/61** tests passed, four new with 12 positive and 44 negative source cases, actual recursive propagation, multiple payloads, nested catch/rethrow, skipped arguments/restored stack, short-circuit effects, scalar/Unit success, aggregate handler result, invalid tag SIGILL and fatal divide exit70 uncaught.
- Independent CLI suite **409/409**: 366 prior and 43 new exception cases, native exact behavior, static effect/identity/flow requirements, no unsupported resources or finally, actual fatal trap bypass.
- Native example **8,688 bytes** SHA-256 `a118be067df05137269c33cb078c103b0a82053aaaba0d430859a99e0e4cb6fe`, prints Ada, 99 and Finished. Hello remains **8,640 bytes** SHA-256 `ce8d0099a18a6e79b99a625a5aa458d4e352d3aa7b6055bb60f6078d09196bcf`.

[Exact typed-exception semantics](../specification/typed-exceptions.md). No finally, async exceptions, generalized exception cleanup, resource ownership interaction or formal verification. No production assurance; unchanged console-only seccomp profile.
