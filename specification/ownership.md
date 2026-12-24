# Ownership and memory safety

The implemented 0.3 [struct subset](structs.md) and 0.4 [enum subset](enums-match.md) and 0.5 [Optional/Result built-ins](optional-result.md) have finite copy-value semantics only. They do not implement the ownership or borrow checking described below.

Target: statically checked affine ownership inspired by Rust, infer lifetimes/regions conservatively to approach Go's ergonomics. A resource has one exclusive owner or explicitly synchronized/shared ownership; copies exist only for types shown to be copyable. Borrow creates a tracked loan on a live place, not an independent owner. Immutable loans prohibit mutation; exclusive mutable loan prohibits overlapping aliases. Move consumes the source and transfers destructor responsibility. Reinitialization after move must be explicit, with no live loans. Destruction occurs exactly once on each valid control-flow path unless resource is explicitly transferred or a fatal process abort makes normal cleanup impossible.

Judgments track path-sensitive initialization and loans. Let `live(p)`, `moved(p)`, and `loan(p, region, kind)`; overlap holds for prefix paths and uncertain alias/index displacement. When overlap cannot be disproved, reject exclusive mutation/borrow. Region inference computes constraints from lexical scope, dataflow, return values, closure captures and task lifetimes; borrowed return values cannot outlive owner. No use-after-move, use-after-free, double free, dangling reference, unchecked pointer offset, uninitialized load, or unchecked bounds access. No ordinary application `unsafe` escape hatch.

Model shared handles and atomic/synchronized types explicitly. Shared ownership does not make mutation safe: require synchronization or immutable sharing. A value can cross task/thread boundaries only if proven transferable under ownership and capabilities; borrowed task references may cross only if region and synchronization support lifetime. Partial initialization/destruction, pattern matching moves, exceptional exits, cancellation and nested structures require separate conformance tests.

Implement scalar value and lexical scope subset first, then stack/heap owners, move, borrow, region inference and aggregate cleanup. No heap/borrow feature advertised simply because a scalar subset has no exposed allocation. Trusted low-level runtime operations need isolated implementation modules, minimal FFI, audits and target-specific invariants. Arena ownership and escape analysis must not bypass lifetime rules; optimizers may remove allocations only with preservation proof. Heap and network resource limits remain mandatory to prevent denial of service.

The [0.7 generic aggregates](generic-aggregates.md) are finite copy-only values. They do not implement ownership, borrowing, heap allocation or region inference.

The [0.8 stack borrowing reference](stack-borrows.md) extends this with explicit shared/exclusive call-scoped whole-local loans. The broader move/ownership/heap/region model below is still a target.

The [0.9 affine-values reference](affine-values.md) adds consuming moves and conservative availability for explicit scalar Owned<T> wrappers. Aggregate/heap ownership and resource destructors remain target features.

The [0.10 native arena](native-arena.md) implements bounded actual unique scalar-cell allocations with scope/return cleanup. General heap ownership, nested resources, borrows, regions and user-defined destructors remain target features.

The later [0.13 exceptional arena cleanup](exceptional-cleanup.md) permits local affine/arena owners with conservative whole-expression and lexical-floor restrictions in exception mode. Affine signatures, reference parameters and general ownership unwinding remain excluded.

**0.30 status:** [Owned rollback-only trusted-host write transaction](postgresql-owned-transaction.md) is a separate move-only Rust handle that irreversibly rolls back and discards on any failed operation; caught errors cannot allow a later commit. The prior native source profile is fixed-scope, not yet a general ownership-managed source transaction or in-scope catch interface.
