# Linux AArch64 immutable-value console preview (experimental, isolated target)

This is a native AArch64 Linux little-endian **console subset**, not general ARM backend parity. No production deployment, public release, macOS/Windows/Android support, listener or database runtime, or formal compiler correctness claims. Cross-build evidence is not native kernel evidence.

## Entry points

- `xeo check --target linux-aarch64 SOURCE.xeo`: frontend checks plus the closed target-specific typed-IR whitelist.
- `xeo build --target linux-aarch64 SOURCE.xeo [-o OUTPUT]`, and `xeoc --target linux-aarch64 SOURCE.xeo [-o OUTPUT]`: native static ELF64 little-endian EM_AARCH64, assembled and linked by GNU AArch64 tools. Cross-build from little-endian Linux x86_64 requires `aarch64-linux-gnu-as` and `aarch64-linux-gnu-ld`; native Linux AArch64 uses GNU `as` and `ld`.
- `xeo run --target linux-aarch64 SOURCE.xeo`: native-only. On x86_64 the command refuses before compilation/execution; no emulator fallback.
- Default ARM output is `SOURCE_DIRECTORY/build/linux-aarch64/SOURCE_STEM`, separate from the unchanged x86 output directory. AArch64 hosts require explicit target selection. Unsupported targets and unsupported typed IR are rejected, including from unused functions.
- The frontend may erase unused declarations; target admission is on the **actual resolved runtime IR**, never a claim that all nonadmitted source syntax is refused before lowering.

## Admitted native semantics

Primitive signed and unsigned 8/16/32/64-bit integers, Bool and immutable String; Unit results; checked direct calls/returns, local slots, if/while, equality/comparison, short-circuit Boolean expressions, signed negation, checked arithmetic and numeric conversions, literal stdout via statically authorized import. Distinct UInt/Int, Bool and String nominal values preserve frontend identity and require explicit unwrap; equality is admitted only for comparable same types.

Immutable by-value structs, enums, Optional/Result, and concretely specialized generic functions and aggregates use the existing closed typed frontend layout (one to eight flattened 64-bit words; enum tag consumes the first word). Construction evaluates source fields in source order, with checked nonoverlapping in-range offsets; structs cover their whole representation, while enum inactive payload words are zeroed before field initialization. Field projection is struct-only and range-checked. Match evaluates the enum once, checks a tag before any payload binding, copies payloads before arm code, and traps if dispatch has no matching tag. The frontend remains authoritative for declaration-specific field types and exhaustive match; this is no proof of arbitrary externally forged IR.

Native stack layout uses caller-owned scratch for returned aggregates and by-value argument snapshots, whole callee-owned copies, checked local roots and range/definite availability, and a checked exact scratch count. The frame is bounded by the existing 4096-qword activation limit; no resource bound is claimed across arbitrary recursion. Aggregates cannot store references/owners or escape as native frame pointers. The private Xeo calling convention follows AAPCS64 stack alignment and register preservation: x29/x30 frame/link, x0..x5 scalar or aggregate snapshot-address arguments, x0 scalar results, x8 caller-owned aggregate result address saved before nested calls; aggregate result arity follows existing frontend maximum five arguments. It is **not an external C FFI aggregate ABI**. Storage remains in caller/callee stack frames or immutable literal data, not writable ELF segments or a heap.

The target checks all actual runtime IR functions before emitting assembly, including unused ones. Fixed arrays/index/length, ownership, references, arenas, owned heap, recoverable throws/try/finalizers, proof/contract gates, listener/web/database profiles and future unrecognized IR variants are rejected. Heap capability manifests are rejected even if the allocation would be unused. No x86 fallback, source-level assembly escape hatch or unchecked wrap/truncation. Resolved frontend IR does not expose a public raw-IR execution interface.

Signed and unsigned addition/subtraction use NZCV overflow/carry checks; multiplication checks both halves (signed high limb equals low-limb sign extension; unsigned high limb zero); division/remainder explicitly reject divisor zero and signed MIN/-1, which A64 hardware itself does not trap. Width checks preserve canonical sign/zero-extended values. Conversion checks mathematical range (including unsigned to signed, not reinterpretation). Decimal printing treats signed MIN magnitude safely and preserves UTF-8 byte strings.

## Enforcement and evidence

AArch64 Linux UAPI syscall ABI: x8 syscall number; x0..x5 arguments, x0 result. `prctl` (167) sets no_new_privs and installs classic seccomp-BPF before language entry. Either startup failure exits 125 before user code. This policy checks AUDIT_ARCH_AARCH64 0xc00000b7 at offset 4 before exact syscall number at offset 0. Only exit (93), or with approved stdout, write (64) of exactly fd 1, both dwords of the 64-bit argument checked (offsets 16 and 20). All mismatched architectures/other syscalls/FDs use KILL_PROCESS. No network/process/filesystem access. Runtime arithmetic failure exits 70; ordinary stdout I/O error exits 74. Inherited fd1 may be any destination supplied by the launcher; this is not path-aware mediation or a resource sandbox.

Host secure-file reads use correct native O_NOFOLLOW (0x8000 on Linux AArch64; x86_64 unchanged 0x20000) and O_NONBLOCK, with underlying regular-file/inode checks. The native ARM host explicitly denies all database dispatch before any broker or migration entry. No use of x86 child or fstat layout on ARM.

The actual linked ELF validates machine/type/endianness, static no interpreter/dynamic header, executable file-backed entry and non-executable stack, and no writable PT_LOAD segment in this immutable console profile. The linked exact filter bytes and read-only native sock_fprog descriptor are verified, with pointer and length bound to those loaded bytes. Existing canonical manifest evidence remains executable-bound. Sidecars use honest target/profile and source/executable SHA; they do not claim kernel acceptance by merely existing. Native ARM proof/contract evidence is explicitly unsupported. No separate runtime sidecar verifier.

## Acceptance gates

Cross mode (Linux x86_64): build the actual CLI using the checked-in lock, install signed official GNU cross binutils, run:

`python3 validation/arm64_console_acceptance.py --mode cross --xeo target/debug/xeo --xeoc target/debug/xeoc --baseline-xeo /path/to/reviewed/x86/compiler`

Every real cross-built ELF is inspected for architecture, segments, exact filter including linked descriptor, sidecar hashes, and manifest evidence. Mathematical oracle fixtures are compiled but **not executed**. The optional baseline is the exact reviewed x86 compiler on the same host/toolchain; both default and explicit x86 paths must be byte-identical for binaries and four evidence files. No fallback when cross tools are unavailable.

Native real Linux AArch64:

`cargo test --locked --offline -p xeo-compiler --test aarch64_native`

`python3 validation/arm64_console_acceptance.py --mode native --xeo target/debug/xeo --xeoc target/debug/xeoc`

Native test-only injection exercises real startup/filter bytes with prohibited syscalls, fd2, high 32-bit descriptor contamination, unapproved fd1, mismatched architecture, and two kernel-rejected startup configurations (125); no escape in language syntax. Native CLI corpus exercises actual stdout/UTF-8, all signed/unsigned widths, boundary arithmetic and comparison, all 64 numeric conversion pairs, overflow/zero/min traps (70), nested six-argument calls and recursion, short circuit, real I/O error (74), source/manifest symlink and FIFO denials, and unsupported profile rejection. Aggregate acceptance extends these with exact value/output cases for nested and one-word structs, enum payload snapshots, maximum 64 tags and 4096-word frames, nested/recursive aggregate returns, mixed scalar/aggregate calls, constructor/argument order, nominal identity, Optional/Result and concretely specialized generic values, plus arithmetic traps inside construction and matching. Test-only native probes dirty inactive enum slots to verify zeroing and inject an invalid tag to verify a trap before any payload access. Malformed-IR unit tests reject wrong frame/scratch/ranges/nominal identity and enum tags/bindings. Kernel CPU checks prevent treating ordinary user-mode QEMU as native evidence.

The isolated `arm64-preview` GitHub Actions workflow runs only the public preview branch on `ubuntu-24.04-arm`, contents:read, no secret access/publish step, exact pinned Rust and verified GNU tools. It is a separate native gate, not a substitute for x86 baseline regression evidence. The workflow definition alone does not prove it has run. Verify actual job logs and exit statuses before claiming native support. Native OCI or public release readiness is separate.

Primary toolchain references: [GitHub-hosted runner labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners), [official checkout pinned v4.2.2](https://github.com/actions/checkout/commit/11bd71901bbe5b1630ceea73d27597364c9af683), Linux UAPI `asm-generic/unistd.h`, `linux/audit.h`, `linux/seccomp.h` and `linux/filter.h`, AAPCS64. Verified cross binutils: signed Debian trixie snapshot 2026-12-21, binutils-aarch64-linux-gnu 2.44-3 amd64, SHA256 6e5a9be38121213dda42189a525db01aad4dc52194b577d7d73d659a5843ce6c; extracted locally without system installation.
