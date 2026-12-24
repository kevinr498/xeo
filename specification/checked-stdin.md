# 0.80 — checked inherited decimal input (experimental Linux x86-64)

This is the first real restricted external input boundary under XE-IN-01/02 of the security charter. It is not a general-purpose taint tracker, string parser, file API, stream/HTTP input handler or formal information-flow proof.

An explicit manifest input grant is required:

    [security]
    default = "deny"

    [console]
    stdout = true

    [input.stdin]
    format = "uint64-decimal-line-v1"

The exact main-entry source prefix is:

    import std.input
    import std.io
    fn main() {
        let raw: Untrusted<DecimalLine> = input.readDecimal()
        let parsed = input.validateUInt64(raw)
        match parsed {
            Ok(n) => { io.println(n) }
            Err(error) => {
                match error {
                    Io => { io.println("Io") }
                    Empty => { io.println("Empty") }
                    Malformed => { io.println("Malformed") }
                    Overflow => { io.println("Overflow") }
                    TooLong => { io.println("TooLong") }
                    Trailing => { io.println("Trailing") }
                    MissingTerminator => { io.println("MissingTerminator") }
                }
            }
        }
    }

The restricted compiler checks exact immutable source-only raw token binding, unconditional one-time consumption by the named validator, and immediate exhaustive handling of the resulting typed Result<UInt64,InputError>. No raw bytes/address/owner representation becomes an ordinary typed-IR value. Only compiler-owned unspellable trusted input intrinsics represent the native read and validation operations. The validation result is the ordinary initialized native two-word Result aggregate, with exact success value or closed InputError tag; the user writes ordinary typed exhaustive matches and supported copy-safe scalar operations. No host execution evaluator.

The closed checker rejects raw token constructors, copying/rebinding/reuse, printing/serialization/cast/unwrap, using raw in other sinks, arbitrary source declarations/parameters or references, missing direct/exhaustive handling, unsupported control flows and capability mixing. No vector/heap/GC/database/general network or other external input authority is implied. A validated UInt64 is proven by these runtime checks to be canonical in this specific decimal format/width, not generally authorized or sanitized for another context. InputError values are not raw input.

## Descriptor, kernel and native bound

The runtime uses only launcher-authorized inherited fd0. The trusted startup checks no_new_privs and personality guard; fstat requires S_IFREG and F_GETFL requires read-only (write-only/read-write/O_PATH/O_DIRECT and other forbidden conditions reject), then inherited descriptors are restricted and seccomp installed. Missing/closed/pipe/FIFO/socket/tty/device/directory or unapproved flags fail125 before application output. A Linux S_IFREG inode may be a pseudo-file or concurrently changing file, and reads use the current inherited offset. No stable contents, actual disk-file guarantee, or hard I/O completion deadline is claimed.

The filter permits only read(fd=0, exact static byte address, count=1) with full 64-bit argument checks, separately approved stdout fd1 write, and exit. With no authorized stdout, no write permission. It permits no open, lseek, different descriptor, different buffer/count, general filesystem, network, subprocess or executable mapping. The x86 ELF/range/W^X startup policy remains active.

The native runtime makes at most 22 one-byte read attempts without unbounded retry. A successful decimal line consists of 1–20 ASCII digits plus a single LF, with actual EOF observed by the next read. Leading zero is rejected except for exactly digit 0. Maximum value is UInt64(18446744073709551615). Width, bytes and checked multiply/add prevent overflow or ambiguous encodings. The runtime stores only bounded input in private state (0→1→2); validation consumes once, returns exact initialized tag/payload, then best-effort clears the private byte storage, count and IO metadata. This is not a general secret-erasure or side-channel guarantee.

Error precedence in the admitted profile:

1. Encountered I/O error (including EINTR; no unbounded retry) is Io.
2. Empty EOF is Empty. First LF followed by any already observed byte is Trailing.
3. No LF with more than 20 observed bytes is TooLong; shorter nonempty absent LF is MissingTerminator.
4. LF alone is Empty; >20 preceding bytes is TooLong.
5. Nondecimal/leading zero is Malformed; exact digit accumulation overflow is Overflow.
6. Only canonical digits in range with exact terminating LF and actual EOF yield Ok(UInt64).

A 22-byte truncated input is never accepted. Handled typed input errors can normally return process exit0 by application design; unexpected internal runtime state is integrity exit102; startup-policy failure125; ordinary checked arithmetic on validated values continues to use normal overflow traps. The runtime itself prints no raw bytes. User code may explicitly disclose a validated numeric result through its approved stdout capability. No raw bytes enter compile artifacts, policy hashes or diagnostic output.

## Evidence and validation

New console-untrusted-decimal-input-v1 profile with exact input_stdin_format_approved = uint64-decimal-line-v1, input_stdin_effective true only with admitted source, max_read_bytes22, read-only regular fd/current-offset evidence, internal integrity102, and actual postfilter syscall list. If only a grant exists without admitted input, input_stdin_effective false and no read. Existing legacy source profiles do not gain any input privilege or runtime code.

Verification reports list actual typed lexical and native validation checks and report no proven properties (formal_verification unsupported for this entire boundary). No blanket taint theorem or proof of native machine code.

    python3 validation/checked_stdin_acceptance.py --compiler target/release/xeo --report input.json

The 208 independent actual checks cover canonical extrema, malformed input/width/EOF/leading zeros/trailing/overflow, 128 seeded differential data cases, exact bounded consumed offset, actual FD type and mode rejections, ordinary typed arithmetic and overflow, no raw-input disclosure in artifact or output, approved-but-unused grant, explicit stdout, source token escape and unsupported capability rejections, and actual evidence/digest. Dedicated native tests additionally probe forced I/O error, start-policy denials, invalid state, exact private clearing, Result layout, and prohibited syscall argument variants. Old non-input binaries and reports remain byte-identical. General Untrusted<T>, other context-safe validators, general Secret<T> beyond the isolated [0.81 equality profile](secret-equality.md), streaming/HTTP/network input, resource-owning compositions, and universal information-flow analysis require distinct verified future stages.
