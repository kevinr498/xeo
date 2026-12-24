# 0.79 — effective native executable hardening (Linux x86-64)

This milestone implements a narrowly scoped part of XE-BIN-01 and XE-CAP-01 from the security charter. It is not a claim of production-level exploit resistance, complete compiler correctness, or PIE/ASLR/CFI support.

## Fail-closed runtime startup

All existing Linux x86-64 compiler-generated native console, listener and database-child emitters use a common read-only personality query before application dispatch. The query calls Linux personality(0xffffffff) using syscall135, not a personality-setting operation. A negative result or READ_IMPLIES_EXEC (bit22) terminates with status125. Console startup checks after no_new_privs and before existing heap/GC mappings; listener startup checks before creating and binding its socket; database children perform existing inherited-pipe/descriptor checks and no_new_privs before the guard and before their request/transaction dispatch. Existing trusted preparatory operations remain scoped. No new post-filter syscall permissions are added. The old heap/GC query is retained once, not duplicated.

Runtime memory W^X means writable mappings are not executable, not merely ELF flags. Kernel behavior for inherited personality can vary. Tests inspect actual child mappings on the supported real Linux x86-64 target. The test-only injected negative/unsafe query branches must fail125 before any application output, socket bind or DB request; injected prohibited syscalls must SIGSYS. Actual inherited READ_IMPLIES_EXEC requests via setarch are recorded honestly: a kernel may clear the flag during exec, or the launcher may refuse it, so an ordinary ready process with NX mappings is not evidence the unsafe personality survived. Fatal startup failure has no language-level cleanup promise.

Existing trusted host Rust CLI and optional libpq broker are not themselves compiler-generated sandboxed child executables and are not claimed to have the same native startup or denial boundary.

## Closed generated ELF validation

The toolchain accepts only the expected Linux x86-64 static native artifact profile. It validates:

- Bounded regular, single-link generated ELF file; symlink-resistant opening and exact checked file identity/length under the documented stable private build directory assumption.
- ELF64 little-endian ET_EXEC/EM_X86_64 and correct version/header sizes. At most 32MiB image, 64 program headers and a bounded optional section table.
- Checked file offsets, lengths, memory ranges and canonical conservative lower-half user virtual addresses. At most 64MiB mapped span, 4KiB page alignment/congruence, no arithmetic overflow or overlapping page-rounded virtual LOAD ranges.
- Closed program header types: LOAD restricted to R/RX/RW, and exactly one RW/non-executable GNU_STACK. No interpreter, dynamic load, W+X mapping, or silently ignored unknown header.
- RX LOADs wholly backed by file bytes; entry exactly inside a file-backed non-writable executable range; immutable R-only LOAD contains the ELF and program headers.
- Exact file byte ranges disjoint. Reject rounded source-file page alias involving executable segments, including the relevant prefix of zero-file-byte BSS. Legitimate GNU ld nonexecuting R/RW file-page sharing is permitted only when file byte ranges and virtual page-rounded ranges are disjoint; kernel mapping checks separately validate effective permissions.

Expected policy/asset evidence must appear wholly inside file-backed R-only LOAD contents, not an arbitrary unloaded section or writable segment. This validates scoped generated layout and evidence presence, not arbitrary executable authenticity, trusted toolchain integrity, or a proof that native code consumes a particular evidence byte. No general ELF loader or untrusted executable admission interface is offered.

Builds report startup_memory_policy = linux-x86_64-query-reject-read-implies-exec-v1 and elf_validation = elf64-static-wx-v2, exact executable SHA256, and whether canonical policy evidence was loaded read-only. These describe actual checks; reports cannot alter authority. DB typed SQL/DDL, approved parameter bindings, broker protocol/transaction semantics and capability policy remain separate; child bytecode hashes changed deliberately where startup was hardened. Empty authority is still deny-by-default.

## Acceptance

    python3 validation/native_wx_acceptance.py --compiler target/release/xeo --report wx.json

The independent native CLI suite checks 65 outcomes spanning eight console profiles, normal and inherited personality requests, plus five actual one-shot/static loopback service variants. It parses ELF layout separately, checks effective /proc mapping permissions, no_new_privs and seccomp, confirms actual loopback responses, and validates security evidence against executable SHA. It separately reports any inherited-request unavailability.

Dedicated compiler native kernel tests cover 15 emitter/profile cases including both raw and HTTP listener and eight DB pipe child variants, forced personality errors/unsafe bits125 and prohibited syscall SIGSYS. Strict ELF negative tests cover malformed headers and segment/page/stack/entry/evidence constraints. Existing listener failure-injection tests were updated for the added guard stages; the prior assertions remain and new forced guard failures are covered. This is a security-driven change, not a relaxation of regression gates.

This milestone retains known safe legacy semantics and documents intentional artifact changes. It does not prove all memory safety, absence of side channels, untrusted linker safety, ASLR/PIE, stack canaries, CFI/CET, arbitrary relocations or target parity. Other architectures require their own independently validated enforcement.
