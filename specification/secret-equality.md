# 0.81 — sealed secret equality (experimental Linux x86-64)

This implements an isolated, compiler-owned part of XE-SEC-01. It is not a general-purpose Secret<T>, password hashing, authentication framework, complete information-flow checker, cryptographic library, or proof of side-channel resistance.

The exact manifest and source example are in [examples/secret_equality](../examples/secret_equality). Explicit approval of `[secret.compare] format = "fixed32-equality-v1"` grants a single native fixed-width comparison; stdout is a separate capability. The admitted source prefix declares two distinct immutable tokens:

    import std.secret
    import std.io
    fn main() {
        let candidate: Secret<Bytes32> = secret.readCandidate()
        let expected: Secret<Bytes32> = secret.readExpected()
        let comparison = secret.discloseEqual(candidate, expected)
        match comparison {
            Ok(equal) => { io.println(equal) }
            Err(error) => {
                match error {
                    InvalidInput => { io.println("InvalidInput") }
                }
            }
        }
    }

Both secret tokens are source-only, nonconstructible, noncopyable and non-disclosable outside their one exact operation. Only compiler-owned unspellable intrinsics carry their data to native code; ordinary IR receives a closed Result<Bool,SecretInputError>. The exact case-sensitive identifier Secret is reserved throughout ordinary and database source, so an application cannot declare its own lookalike marker. Bytes32 and SecretInputError are reserved by the isolated profile only; independent ordinary types using those names do not acquire any secret semantics. The special profile permits only leading std.secret and optional std.io imports, exact token declarations in order, one explicitly named comparison and direct exhaustive matching. Ordinary continuation code cannot name or shadow the tokens, construct the secret error/result independently, take addresses, print or cast secrets, move them to owned or managed memory, or repeat the comparison. General modules, databases, heap, GC, filesystem, and network composition are excluded.

## Runtime boundary

Only Linux x86-64 native console binaries with this profile use two launcher-authorized inherited regular read-only descriptors: fd0 (candidate), fd3 (expected). Startup checks no_new_privs, inherited personality, and sets then checks the effective nondumpable state (PR_SET_DUMPABLE(0), PR_GET_DUMPABLE == 0) before input; either failed check exits 125. Both descriptors must satisfy S_IFREG and F_GETFL read-only; O_PATH and O_DIRECT are rejected. Missing/closed descriptors, pipes and other nonregular inputs fail before processing. Higher inherited descriptors are closed as specified by the isolated profile. This is not a stable physical regular-file or bounded wall-clock guarantee: pseudo-files and concurrently changing files may satisfy these checks. Current open-file offsets are used; shared open-file descriptions advance sequentially, not as two independent copies.

After startup the exact seccomp policy permits only read(fd0, exact candidate byte address, count1) or read(fd3, exact expected byte address, count1), explicitly granted stdout write, and exit. Full-width argument checks exclude other descriptors, pointers, lengths and crossover combinations. No general filesystem access, networking, subprocess, raw syscall API, or post-filter dumpability changes are authorized. The ordinary inherited-personality and generated ELF W^X rules remain active.

Each input is valid precisely when 32 arbitrary bytes (including NUL) followed by actual EOF are observed, with at most 33 one-byte attempts per descriptor. Length/framing/negative I/O failures are indistinguishable as InvalidInput and cannot be coerced into equality. No retry loop or input-dependent error detail is exposed. On two valid inputs, a fixed 32-iteration XOR/OR accumulation examines every byte, and native code returns only the equality bit. This reviewed instruction sequence does not early-out on the first mismatch. It does not claim constant-time I/O, cache/microarchitectural or end-to-end timing behavior. Explicit private buffer, scratch and status clearing occurs before the typed result enters ordinary code; this is best effort and does not imply universal erasure of copies, CPU state, host kernel caches or launcher files. An ordinary same-UID process was denied access to the live nondumpable process's maps and mem pseudo-files; no privileged host protection or successfully observed maps are claimed for that nondumpable process.

Expected startup failure is exit125; internal invariant failure is exit103. Successful handled invalid input may return normally. Input data is not printed, hashed or embedded into build, security or verification artifacts. User code may explicitly disclose the one comparison bit or generic InvalidInput through a separately approved sink, so this feature is not an authentication, request-throttling or oracle-prevention solution.

## Verification and evidence

The security report distinguishes approved format, effective profile, exact per-fd read bound33, nondumpability check, one equality-bit-or-invalid-input disclosure and internal integrity exit103. An unused approval adds no secret runtime or read capability. Tests include ordinary/source/schema impersonation denial, actual native byte and length checks, descriptor restrictions, exact BPF argument probes, failure-before-read for both dumpability gates, complete loop counter and disassembly checks, private clearing, and prior generated application parity. No claim of formal proof. The independent black-box acceptance suite performs 226 checks against the pinned release compiler, with 128 seeded differential cases and no secret data in the report.

    python3 validation/secret_equality_acceptance.py --compiler target/release/xeo --report secret-equality.json

Next steps require distinct reviewed implementations for typed secret payloads and sources, destination-specific authorized disclosure, credential providers and rotation, cryptographic primitive integration, safe ownership/GC interactions, wider information flow, and formal guarantees under explicit assumptions.
