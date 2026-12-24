# Xeo 0.1 bootstrap language reference (implemented subset)

This historical 0.1 baseline is derived from that release’s Rust lexer/parser, semantic lowering, native backend and CLI source. For later integer widths, checked conversions and nominal types, see [numeric-nominal.md](numeric-nominal.md); for typed value structures, see [structs.md](structs.md); for algebraic enums and exhaustive match, see [enums-match.md](enums-match.md). The [roadmap](roadmap.md) separates implemented features from tests and full target semantics. This is an experimental single-source, native Linux x86-64 console subset, not the full target language; not a production security audit or formal proof.

## Source format and accepted grammar

UTF-8 source; ASCII identifiers `[A-Za-z_][A-Za-z0-9_]*`; whitespace including newlines discarded lexically, `//` single-line comments. Current reserved words only `import fn let var return if else while true false`. Others may become reserved in later release. Quoted immutable string literals support raw Unicode characters except embedded CR/LF, and escapes `\n`, `\r`, `\t`, `\\`, `\"`, `\0`. No numeric separators, Unicode escape notation, floats, block comments, arbitrary modules or multi-file imports. A decimal integer token must fit signed Int64; special directly negated minimum literal `-9223372036854775808` accepted.

```ebnf
source        = [ "import" "std" "." "io" [ ";" ] ] { function } EOF ;
function      = "fn" IDENT "(" [ params ] ")" [ "->" ret_type ] block ;
params        = param { "," param } [ "," ] ;
param         = IDENT ":" value_type ;
ret_type      = value_type | "Unit" ;
value_type    = "Int" | "Bool" | "String" ;
block         = "{" { ";" | statement [ ";" ] } "}" ;
statement     = binding | return_stmt | if_stmt
              | while_stmt | assignment | expression ;
binding       = ("let" | "var") IDENT [ ":" value_type ] "=" expression ;
return_stmt   = "return" expression | "return" (* only before ';' or '}' *);
if_stmt       = "if" expression block [ "else" (block | if_stmt) ] ;
while_stmt    = "while" expression block ;
assignment    = IDENT ("=" | "+=" | "-=" | "*=" | "/=" | "%=") expression ;
expression    = disjunction ;
disjunction   = conjunction { "||" conjunction } ;
conjunction   = equality { "&&" equality } ;
equality      = ordering { ("==" | "!=") ordering } ;
ordering      = sum { ("<" | "<=" | ">" | ">=") sum } ;
sum           = product { ("+" | "-") product } ;
product       = unary { ("*" | "/" | "%") unary } ;
unary         = ("-" | "!") unary | primary ;
primary       = decimal_int | string | "true" | "false"
              | IDENT | call | "(" expression ")" ;
call          = (IDENT | "io" "." "println") "(" [ args ] ")" ;
args          = expression { "," expression } [ "," ] ;
```

The grammar describes accepted, statically valid forms. Parser can tokenize other dotted module/call forms but semantic or capability rejection follows. Statements are not line-delimited in this version; semicolons may disambiguate. No standalone brace blocks, break/continue, nested functions, field/method access, function values, lambdas, defaults, annotations, models, pattern matching, for loops, exception or contract syntax. Explicitly declare `main` exactly once, no parameters, Unit result (default return type). Only one optional `import std.io` before functions. Function parameters immutable (max 6); duplicate parameter/local in same lexical scope invalid; inner branch/loop may shadow outer binding. Local initialization required; `let` immutable, `var` assignable without type changes. A variable enters scope after its initializer has been evaluated. Call args evaluated left-to-right. A non-Unit value cannot be discarded as expression statement. Main cannot be called as ordinary function. Use semicolon or closing brace immediately after a bare return. A non-Unit function must visibly return on all paths; loop termination conservatively not inferred. Statements following guaranteed return rejected. Unknown variables/functions and types are errors.

## Scalar semantics

Int = signed 64-bit; Bool values true/false, no truthiness; String = immutable statically stored UTF-8 literal data (byte length plus bytes, not NUL-terminated); Unit return-only, cannot be stored or passed. Equality supported only for same-type Int or Bool. Ordering and binary arithmetic Int only. Unary - on Int and ! on Bool; logical operators Bool and short-circuit. Arithmetic overflow and division by zero emit checked fatal process status 70 (including min/-1 for division and remainder); literal out of range rejected by compiler, but constant expression overflow is a runtime trap, not statically verified. No floats/decimal/arrays/structs/nominal/refinement/heap/borrow/GC. No arbitrary dynamic object, conversion or unsafe escape. Recursion and iteration supported but no explicit runtime stack, CPU or instruction budget; exhaustion can terminate process or hang. Do not infer memory safety proof from absence of user pointer operations.

```xeo
import std.io
fn factorial(n: Int) -> Int {
    var result: Int = 1
    var k = n
    while k > 1 {
        result *= k
        k -= 1
    }
    return result
}
fn main() {
    let greeting = "Hello, Xeo!"
    io.println(greeting)
    io.println(factorial(5))
}
```

`io.println` is the only intrinsic, requires explicit source import, takes one String/Int/Bool and emits byte UTF-8, decimal signed integers or true/false plus newline to inherited stdout FD 1, returning Unit. For now the source import authorizes the module/whole compiled source unit; no per-function/package attenuation. Other imports/dotted calls rejected. Any ancestor `xeo.toml` manifest detected by CLI causes refusal rather than silent disregard; full manifest semantics not implemented.

## Native lowering and security profile

Rust implementation: lexer -> typed AST -> name/signature/static checking and resolved typed IR -> x86-64 assembly -> GNU as and GNU ld -> static ELF, no libc/dynamic loader/interpreter. Function params passed in six integer registers (rdi,rsi,rdx,rcx,r8,r9), 16-byte aligned stack, 8-byte slots and rax result. String data read-only; byte storage with length. Syscalls only in isolated generated runtime. Native entry before user main sets Linux `no_new_privs` and seccomp classic BPF with x86-64 architecture check and exact syscall IDs (x32 variants denied). When std.io imported, allow exit and write only fd=1 (including full-width numeric check); without import, allow only exit. Other calls killed by seccomp policy. If required prctl/filter fails, terminate 125 without main. Successful execution exit 0. Console write loop handles short writes/EINTR; other write failure terminal 74 (host signal termination may occur on broken pipe). Runtime trap status 70 checked arithmetic. Stdout is supplied by launcher and may be redirected to file/pipe/socket; the program cannot itself open those resources. Existing caller-supplied FD 1 is an explicitly authorized channel, not proof that no external effects exist. Other inherited descriptors are not accessed by allowed post-startup calls. Static ELF checks deny dynamic loader/dynamic section, executable stack or writable+executable load segment. No general runtime resource bounds, network/broker, filesystem path controls, TLS, process, environment, FFI, dynamic loading, heap or ownership checking. Compiler/build tool process itself is trusted and not subject to generated app sandbox. Kernel restrictions may preclude initialization; fail closed rather than bypass. TCB includes Rust host toolchain, GNU as/ld, sha256sum, Xeo and kernel.

## CLI and implementation limits

```
xeo check FILE.xeo
xeo build [--release] [--size|--speed] FILE.xeo [-o OUTPUT]
xeo run FILE.xeo
xeoc FILE.xeo [-o OUTPUT]
```

Default output: source directory/build/source stem. Release/profile options same native stripped bootstrap backend; not differentiated optimizers. Unsupported command/options/targets rejected. 256 KiB and 8,192-token source limits; parser nesting 128, per-expression binary chain 64; per-function local slots 4,096. Each successful build emits executable, .security.json, .verification.json, .sbom.json, .provenance.json. Sidecars contain executable digest, describe real scope and unsupported formal verification; SBOM/provenance basic bootstrap inventory, not formal full SPDX/CycloneDX or signed provenance, no runtime sidecar integrity verification. Embedded policy cannot be extended by sidecar editing. Compare executable SHA-256 to report to identify mismatches.

The bootstrap's exact limitations are release-visible. Future target grammar is intentionally broader; see other specifications for design acceptance gates, not implied functionality.

The earlier blanket manifest refusal is superseded by the [0.14 strict stdout-only manifest](capability-manifest.md); unsupported entries still fail closed.

**0.15 implementation update:** The earlier console-only profile remains available. [One-shot IPv4 loopback listener](loopback-listener.md) adds a separate restricted source entry with one exact approved manifest port, checked literal payload, trusted startup descriptor isolation and exact kernel filter. No general networking, HTTP or public service; prior console-only limitations describe historical milestones. TCP port approval alone does not bind or change firewall rules.

**0.16 implementation update:** A separate [bounded native HTTP root-response profile](http-loopback.md) adds exact std.web literal entry, strict 4096-byte request parser, bounded reads/sends and protocol-specific canonical policy fingerprint (network.inbound.protocol=http-one-shot-v1). Console and raw one-shot TCP remain unchanged; no general-purpose web server, TLS, public service or full browser compatibility claim. Earlier no-HTTP wording refers to the 0.15 raw TCP milestone.

**0.17 implementation update:** [One compile-time embedded HTML asset](embedded-html.md) adds explicit source-parent sibling snapshot with safe basename and bounded read, immutable response, separate content SHA256 and effective protocol discriminator http-asset-one-shot-v1. No runtime filesystem access or full frontend/asset directory integration; trusted stable build filesystem and content. Prior console/raw/literal HTTP behavior is preserved.

**0.18 implementation update:** [Bounded sequential HTML connections](sequential-html.md) adds distinct literal count1–16 profile, exact close(fd4) only and trusted state reset, count-specific canonical policy. One listener and one client at a time, every accepted connection counts, no concurrent/long-running public server. Previous one-shot profiles remain unchanged.

**0.19 implementation update:** [Fixed three-asset site](embedded-site.md) adds explicit HTML/CSS/JS sibling snapshots, exact three-route dispatch, deterministic executable-bound content manifest and bounded sequential lifecycle, no runtime filesystem. No full frontend compiler, browser interoperability, arbitrary routes, public server or TLS. Earlier narrower profiles remain unchanged.

**0.20 implementation update:** [Exhaustive finite typed-IR postconditions](finite-postconditions.md) introduces one explicit ensures on restricted pure functions with up to two finite Bool/Int8/UInt8 parameters. Actual total correctness under modeled checked IR, complete finite enumeration and counterexamples; no requires, SMT, proof certificate or machine-code proof. Prior no-proof milestones remain historical.

**0.21 implementation update:** [Total finite preconditions and native guard](finite-preconditions.md) adds optional requires checked for every finite input, nonempty admitted domain, conditional postcondition and actual mandatory native entry guard exit78. Prior no-requires model remains unchanged. No static caller proof, SMT, machine-code proof or database contract claim.

**0.22 implementation update:** [Offline PostgreSQL schema generation](postgresql-schema.md) implements strict scalar/nominal model, explicit constraints and deterministic reviewable DDL/schema/report. Actual PostgreSQL 17.12 tests validate stored-value constraints; no Xeo runtime query, typed binding, connectivity, transaction ownership, automatic migrations or tenant RLS yet.

**0.23 implementation update:** [Offline compiler-typed PostgreSQL reads](postgresql-queries.md) adds a closed static SELECT query declaration, exact logical column/parameter types, immutable emitted quoted SQL with bound slots and typed result/transaction requirement metadata. Actual external PostgreSQL/libpq test proves generated artifacts and separate value binding, not a shipped Xeo connector, runtime transaction, TLS or tenant/security guarantee.

**0.24 status:** [Experimental trusted-host PostgreSQL read runtime](postgresql-runtime.md) supports the bounded verified TLS/SCRAM read subset through Rust and libpq. Offline schema/query artifact semantics are unchanged; no Xeo application-source DB capability, mutations, pooling or tenant isolation yet.
