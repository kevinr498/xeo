# Operational and compiler semantics

## Compilation contract

Input is source files plus exact manifest, locked dependency graph, target, compiler and approved build configuration. A normal application cannot extend capabilities by text loaded at runtime; effective authorities are bounded by the compile-time grant. Build artifacts bind exact source/dependency/configuration hashes to executable and manifest reports. Compilation must be deterministic under declared reproducible profile; filesystem ordering, machine timestamps and nondeterministic diagnostics must not silently affect the executable.

Pipeline: UTF-8 decoding / lexer -> parse AST with source spans -> declaration and module resolution -> type checking/inference -> ownership, control-flow, effect and capability checking -> information flow -> verification obligations -> typed IR -> validated lowering/optimization -> native code generation and linking -> required runtime/OS policy bootstrap -> executable and bound reports. Stages may share compact data structures initially, but no stage can be represented as PASS without actually executing its defined checks. Native code is not C/Rust/Go/JS transpilation. Trusted platform intrinsics may lower to audited OS services.

## Core machine

Define a configuration ⟨P, E, H, R, K, A, O⟩: immutable program P, typed environment E, typed heap H, ownership/borrow state R, control continuation K, available capability set A, observable trace O. A step reduces a statement/expression under the static judgment `Γ ; Δ ; A ⊢ e : τ ! ε`, where Γ binds copyable types, Δ tracks affine/owned resources and loans, ε is a bounded effect set (I/O capability requirements and typed recoverable exceptions). Evaluation is deterministic aside from declared external effects and structured concurrency scheduling. Each store binding has a location, declared type and initialization state; allocation/ownership transfer updates the location state, not the meaning of underlying type.

Represent result values as typed scalars, structural or nominal data, sums, collections and resource handles. No uninitialized location can be read and no null reference is a valid reference. Function arguments, return values and assignments must satisfy both type and ownership constraints. Evaluation of expressions preserves type or produces a typed failure. Every recoverable exception travels with its declared type; runtime integrity failure aborts, never continues with a partially trusted state. No undefined behavior on supported operations is an acceptance goal; proof of soundness is a separate deliverable.

For checked signed 64-bit addition, mathematical computation (a+b) yields an Int64 only if it lies in [-2^63, 2^63-1], otherwise ArithmeticError or documented terminal checked trap in a bootstrap that has no exceptions. Division checks zero and the signed minimum divided by -1. Future typed exception profiles cannot silently convert failure into success. The same rules apply at compile time. Floating-point, NaN, rounding and fixed precision each require explicit semantics.

## Control and termination

Bindings immutable by default; mutable place assigned only via `var` or exclusive reference. Initializer evaluated once before binding enters scope. Block scopes are lexical. All reachable non-void paths must return or throw; unreachable catches and impossible patterns are diagnostics. Condition must be Bool; no truthiness. Match exhaustive on sum constructors; guards cannot count as unconditional coverage unless proven. Return/throw/cancellation deterministically destroys owned resources in reverse construction order. Fatal integrity failures prioritize terminating and deny continuing over best-effort cleanup.

## Native backend acceptance

Define an explicit platform ABI, register use, stack alignment, call preservation, integer representations, bounds checks, relocation model, constant pool and syscall wrapper behavior. ABI-compatible instructions must lower typed semantics; no string-eval runtime or dynamic source compilation. Initial x86-64 Linux native output may use assembly and GNU assembler/linker, a reasonable dependency-light bootstrap. It must not require those tools on the target machine. Later Cranelift/LLVM/LLD are candidates to evaluate with measured compile-time, size, security and correctness; changing backend must preserve observable semantics.

Only report native target support actually executed on that target; cross-compiling without executing is distinctly labeled. No mandatory managed runtime or GC. A runtime or sandbox initialization failure is fatal: no user statement proceeds.

**0.20 implementation update:** [Exhaustive finite typed-IR postconditions](finite-postconditions.md) introduces one explicit ensures on restricted pure functions with up to two finite Bool/Int8/UInt8 parameters. Actual total correctness under modeled checked IR, complete finite enumeration and counterexamples; no requires, SMT, proof certificate or machine-code proof. Prior no-proof milestones remain historical.

**0.21 implementation update:** [Total finite preconditions and native guard](finite-preconditions.md) adds optional requires checked for every finite input, nonempty admitted domain, conditional postcondition and actual mandatory native entry guard exit78. Prior no-requires model remains unchanged. No static caller proof, SMT, machine-code proof or database contract claim.
