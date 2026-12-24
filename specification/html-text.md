# 0.82 — native bounded HTML text-context escaping (experimental Linux x86-64)

This implements a specific XE-IN-02 contextual output boundary: one native operation converts bounded externally supplied printable ASCII into escaped HTML text content. It is not an HTML sanitizer, an HTML document parser, a general Untrusted<T> or SafeHtml type, a browser renderer, or a universal XSS prevention guarantee. It does not make the result safe in HTML attributes, URLs, JavaScript, CSS, comments, raw markup, or any other context.

The complete [example](../examples/html_text/main.xeo) uses this exact isolated source shape:

    import std.html
    fn main() {
        let raw: Untrusted<HtmlTextAscii> = html.readText()
        html.writeEscapedText(raw)
    }

The manifest must explicitly authorize both the defined format and console output:

    [security]
    default = "deny"

    [console]
    stdout = true

    [html.text]
    format = "printable-ascii-escape-v1"

The compiler accepts only two unconditional statements, an exact immutable source-only token declaration and the one explicitly named text-context sink. The token is not an ordinary string, byte array, pointer, or reusable trusted value. Compiler-owned unspellable native intrinsics erase it to checked Unit operations. Copying, casting, constructing, printing, borrowing, shadowing, skipping or repeating the token or sink is rejected. Arbitrary other statements, functions, imports or capabilities are outside this profile. Ordinary user types with similar names do not acquire the capabilities or behavior of this profile. An unused approved format does not add any runtime input privilege or escape machinery to an ordinary application. The explicit stdout grant supplies authority only through the dedicated sink's exact runtime kernel write boundary when the profile is used; no ordinary stdout API is admitted alongside it.

## Native descriptor and runtime boundary

The authorized input is one inherited fd0, verified at startup as regular S_IFREG and read-only, with O_PATH and O_DIRECT rejected. No path lookup, network input, ordinary file API, or general stdout buffer access is authorized. Existing Linux no_new_privs and inherited-personality hardening remains active. Before accepting input the runtime installs its isolated, exact SIGPIPE ignore action using the native Linux kernel sigaction ABI; startup failure exits125. This permits an observed output transport failure to return74 instead of being terminated by the default SIGPIPE signal. No post-filter signal disposition operations are allowed. Higher inherited descriptors are closed as specified by the profile. Regular file descriptors may refer to pseudo-files or concurrently changing content; this is not a stable snapshot of a physical file, atomicity or wall-clock deadline guarantee.

Read at most 129 one-byte attempts from the inherited current file offset. Accept exactly 0–128 bytes followed by actual EOF, each byte in printable ASCII (0x20 through 0x7e). Empty input is valid. Non-ASCII bytes, controls including NUL, CR and LF, missing observed EOF at the permitted bound, and I/O errors are invalid. The complete bounded input is validated before escaping, and the complete escaped text is constructed and checked before the first output. An invalid byte at the very end produces no prefix output.

The exact escaping map is:

| Input | HTML text output |
|---|---|
| & | `&amp;` |
| < | `&lt;` |
| > | `&gt;` |
| double quote | `&quot;` |
| apostrophe | `&#39;` |

All other admitted bytes are copied exactly. Maximum expanded output is 768 bytes (128 double quotes); individual entity bounds are checked. The native sink advances only on a successful actual one-byte write to fd1, with bounded attempts and no unconditional retries. Transport failure (including closed pipe or full device) returns74. If output transport fails after some writes, a prefix of the previously validated and escaped result can have been emitted (including a partial entity); it is not atomic delivery. Output is never emitted before complete source validation. Other defined outcomes: invalid input104, internal runtime integrity failure105, startup failure125, normal success0. The bounded private input/output/scratch (898 bytes) and metadata are cleared according to the runtime's exit paths. This is not a general secure-erasure or side-channel claim.

The actual seccomp filter admits read(fd0, exact static input-byte buffer address, count1), write(fd1, exact static output-byte buffer address, count1), and exit under exact full-width checks. Crossed pointers/descriptors, other counts, high-word variations and general read/write/syscall paths are denied. Generated ELF and native startup W^X requirements continue to apply.

## Verification

The compiler's security evidence identifies the approved format, effective HTML-text-only sink, SIGPIPE disposition startup requirement, max input128, max read attempts129, max output768 and separate exit codes. It does not store external input or its digest. Formal verification is not claimed for this native boundary.

    python3 validation/html_text_acceptance.py --compiler target/release/xeo --report html-text.json

Independent black-box acceptance includes all 256 single byte values, all lengths 0–128, maximum expansion, invalid late byte, oversized and seeded differential data, HTML text injection patterns, actual inherited offsets and descriptor denial, actual broken/full/closed output behavior, compile/manifest bypasses, and unused grants. Dedicated native tests add exact malformed-byte and syscall argument probes, forced SIGPIPE startup failure, native integrity guards, private clearing and observed transport failure after escaped progress. Actual unmodified process mapping observed no W+X and no_new_privs/seccomp active. No claim of universal exploit prevention, complete Unicode, web request integration, HTML attributes/URL/JS/CSS safety, or general taint laundering. Future milestones must establish distinct typed context-specific validators and sink semantics, and then integrate them into native web request/response and component rendering.
