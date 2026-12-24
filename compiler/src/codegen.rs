//! Experimental Linux x86_64 native backend. The input is typed IR, not source
//! strings. GNU as encodes actual x86_64 instructions; GNU ld links an ELF with
//! no dynamic loader or libc. The generated startup locks the process down before
//! calling Xeo code.
//
// The sandbox is deliberately *only* a minimal console profile. Expanding the
// syscall set is not a substitute for path/host-aware capability enforcement.
use crate::{
    ast::{Bin, Unary},
    ir,
    types::{Integer, Primitive, Type},
};
use std::fmt::Write;
const ARGS: [&str; 6] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];

pub fn generate(program: &ir::Program) -> String {
    if let Some(listener) = &program.listener {
        return crate::listener_codegen::generate(listener);
    }
    let mut g = Generator {
        out: String::new(),
        strings: vec![],
        label: 0,
        depth: 0,
        exit: String::new(),
        scratch_next: 0,
        scratch_end: 0,
        hidden_return: None,
        arena_used: false,
        throwing: program
            .functions
            .iter()
            .map(|f| !f.throws.is_empty())
            .collect(),
        exception_target: None,
        exception_exit: None,
        current_throws: false,
        return_target: None,
        frame_arena_slots: Vec::new(),
        frame_heap_slots: vec![],
    };
    g.out.push_str(".intel_syntax noprefix\n.section .text\n.global _start\n.type _start, @function\n_start:\n  and rsp, -16\n");
    g.out.push_str("  mov eax, 157\n  mov edi, 38\n  mov esi, 1\n  xor edx, edx\n  xor r10d, r10d\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n");
    g.out.push_str(crate::x86_startup::PERSONALITY_GUARD);
    if program.html_text {
        // Fixed Linux x86-64 kernel sigaction: SIGPIPE ignored before any
        // read, so closed output pipe yields EPIPE and checked exit74.
        // No postfilter signal disposition authority.
        g.out.push_str("  mov eax, 13\n  mov edi, 13\n  lea rsi, [rip + .Lhtml_sigpipe_ignore]\n  xor edx, edx\n  mov r10d, 8\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n");
        // Exact inherited read-only regular fd0; no path or general stdout.
        g.out.push_str("  mov eax, 5\n  xor edi, edi\n  lea rsi, [rip + .Lhtml_stat]\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n  mov eax, DWORD PTR [rip + .Lhtml_stat + 24]\n  and eax, 0xf000\n  cmp eax, 0x8000\n  jne .Lstartup_fail\n  mov eax, 72\n  xor edi, edi\n  mov esi, 3\n  xor edx, edx\n  syscall\n  test rax, rax\n  js .Lstartup_fail\n  test eax, 0x204003\n  jnz .Lstartup_fail\n  mov eax, 436\n  mov edi, 3\n  mov esi, -1\n  xor edx, edx\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n");
    }
    if program.secret_equal {
        // Reduce ordinary core-dump/ptrace exposure before any secret read.
        // Confirm effective nondumpable state, not only successful SET.
        for option in [4, 3] {
            writeln!(g.out,"  mov eax, 157\n  mov edi, {option}\n  xor esi, esi\n  xor edx, edx\n  xor r10d, r10d\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n  test rax, rax\n  jne .Lstartup_fail").unwrap();
        }
        // Exact inherited regular read-only candidate and expected descriptors.
        for fd in [0, 3] {
            writeln!(g.out,"  mov eax, 5\n  mov edi, {fd}\n  lea rsi, [rip + .Lsecret_stat]\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n  mov eax, DWORD PTR [rip + .Lsecret_stat + 24]\n  and eax, 0xf000\n  cmp eax, 0x8000\n  jne .Lstartup_fail\n  mov eax, 72\n  mov edi, {fd}\n  mov esi, 3\n  xor edx, edx\n  syscall\n  test rax, rax\n  js .Lstartup_fail\n  test eax, 0x204003\n  jnz .Lstartup_fail").unwrap();
        }
        g.out.push_str("  mov eax, 436\n  mov edi, 4\n  mov esi, -1\n  xor edx, edx\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n");
    }
    if program.input_decimal {
        // fstat on inherited fd0 only; exact regular-file type, no path.
        // F_GETFL: O_RDONLY (access bits zero), not O_PATH or O_DIRECT.
        g.out.push_str("  mov eax, 5\n  xor edi, edi\n  lea rsi, [rip + .Linput_stat]\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n  mov eax, DWORD PTR [rip + .Linput_stat + 24]\n  and eax, 0xf000\n  cmp eax, 0x8000\n  jne .Lstartup_fail\n  mov eax, 72\n  xor edi, edi\n  mov esi, 3\n  xor edx, edx\n  syscall\n  test rax, rax\n  js .Lstartup_fail\n  test eax, 0x204003\n  jnz .Lstartup_fail\n  mov eax, 436\n  mov edi, 3\n  mov esi, -1\n  xor edx, edx\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n");
    }
    if let Some(pages) = program.heap_pages {
        assert!((1..=16).contains(&pages));
        writeln!(g.out,"  mov eax, 9\n  xor edi, edi\n  mov esi, {}\n  mov edx, 3\n  mov r10d, 34\n  mov r8, -1\n  xor r9d, r9d\n  syscall\n  test rax, rax\n  jle .Lstartup_fail\n  test rax, 4095\n  jnz .Lstartup_fail\n  mov QWORD PTR [rip + .Lheap_base], rax",usize::from(pages)*4096).unwrap();
    }
    if let Some(pages) = program.gc_pages {
        assert!((1..=16).contains(&pages));
        writeln!(g.out,"  mov eax, 9\n  xor edi, edi\n  mov esi, {}\n  mov edx, 3\n  mov r10d, 34\n  mov r8, -1\n  xor r9d, r9d\n  syscall\n  test rax, rax\n  jle .Lstartup_fail\n  test rax, 4095\n  jnz .Lstartup_fail\n  mov QWORD PTR [rip + .Lgc_base], rax",usize::from(pages)*4096).unwrap();
    }
    g.out.push_str("  mov eax, 157\n  mov edi, 22\n  mov esi, 2\n  lea rdx, [rip + .Lseccomp_program]\n  xor r10d, r10d\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n  test rax, rax\n  jne .Lstartup_fail\n");
    writeln!(
        g.out,
        "  call .Lfn{}\n  xor edi, edi\n  jmp .Lexit",
        program.main
    )
    .unwrap();
    g.out.push_str(".Lstartup_fail:\n  mov edi, 125\n  jmp .Lexit\n.Larithmetic_fail:\n  mov edi, 70\n  jmp .Lexit\n.Lio_fail:\n  mov edi, 74\n.Lexit:\n  mov eax, 60\n  syscall\n  ud2\n");
    if program.functions.iter().any(|f| f.requires.is_some()) {
        g.out
            .push_str(".Lcontract_fail:\n  mov edi, 78\n  jmp .Lexit\n");
    }
    for (i, f) in program.functions.iter().enumerate() {
        if let Some((create, tag)) = program.gc_layout.as_ref().and_then(|layout| {
            let (create, tail) = if let Some(t) = f.name.strip_prefix("$gc_create_") {
                (true, t)
            } else {
                (false, f.name.strip_prefix("$gc_value_")?)
            };
            let tag = tail.parse::<u8>().ok()?;
            (tag > 0 && usize::from(tag) <= layout.types.len() && tag.to_string() == tail)
                .then_some((create, tag))
        }) {
            writeln!(
                g.out,
                ".Lfn{i}:\n  mov {}, {tag}\n  jmp {}",
                if create { "edx" } else { "esi" },
                if create { ".Lgc_create" } else { ".Lgc_value" }
            )
            .unwrap();
        } else if program.gc_pages.is_some() && crate::gc::intrinsic(&f.name).is_some() {
            writeln!(
                g.out,
                ".Lfn{i}:\n  jmp {}",
                crate::gc::intrinsic(&f.name).unwrap()
            )
            .unwrap();
        } else if program.html_text && crate::html_text::intrinsic(&f.name).is_some() {
            writeln!(
                g.out,
                ".Lfn{i}:\n  jmp {}",
                crate::html_text::intrinsic(&f.name).unwrap()
            )
            .unwrap();
        } else if program.secret_equal && crate::secret::intrinsic(&f.name).is_some() {
            writeln!(
                g.out,
                ".Lfn{i}:\n  jmp {}",
                crate::secret::intrinsic(&f.name).unwrap()
            )
            .unwrap();
        } else if program.input_decimal && crate::input::intrinsic(&f.name).is_some() {
            writeln!(
                g.out,
                ".Lfn{i}:\n  jmp {}",
                crate::input::intrinsic(&f.name).unwrap()
            )
            .unwrap();
        } else {
            g.function(i, f)
        }
    }
    if program.html_text {
        g.out.push_str(include_str!("html_text_runtime.S"));
    }
    if program.secret_equal {
        g.out.push_str(include_str!("secret_runtime.S"));
    }
    if program.input_decimal {
        g.out.push_str(include_str!("input_runtime.S"));
    }
    if program.stdout {
        g.out.push_str(IO_RUNTIME);
    }
    if g.arena_used {
        g.out.push_str(ARENA_RUNTIME);
    }
    if let Some(pages) = program.heap_pages {
        writeln!(g.out, ".set .Lheap_block_count, {}", usize::from(pages) * 4).unwrap();
        g.out.push_str(HEAP_RUNTIME);
        if program.heap_access {
            g.out.push_str(include_str!("heap_access_runtime.S"));
        }
        if program.heap_vec {
            g.out.push_str(include_str!("heap_vec_runtime.S"));
        }
    }
    if let Some(pages) = program.gc_pages {
        writeln!(g.out, ".set .Lgc_count, {}", usize::from(pages) * 64).unwrap();
        if let Some(layout) = &program.gc_layout {
            assert!((1..=16).contains(&layout.types.len()));
            writeln!(g.out, ".set .Lgc_type_count, {}", layout.types.len()).unwrap();
            g.out.push_str(include_str!("gc_typed_runtime.S"));
        } else {
            g.out.push_str(include_str!("gc_runtime.S"));
        }
    }
    g.out
        .push_str("\n.section .rodata\n.balign 8\n.Lseccomp_filter:\n");
    // Linux struct sock_filter (u16 code, u8 jt, u8 jf, u32 k).
    // Load seccomp_data.arch; AUDIT_ARCH_X86_64 or terminate.
    // Then load seccomp_data.nr; exact equality excludes x32-tagged numbers.
    let mut bpf: Vec<(u16, u8, u8, u32)> = vec![
        (0x20, 0, 0, 4),
        (0x15, 1, 0, 0xc000003e),
        (0x06, 0, 0, 0x80000000),
        (0x20, 0, 0, 0),
    ];
    if program.html_text {
        // Separate read and write dispatch; full fd, fixed pointer and count
        // exactly one. Nonmatches retain the syscall number.
        for (syscall, fd, pointer) in [(0, 0, u32::MAX - 3), (1, 1, u32::MAX - 4)] {
            bpf.push((0x15, 0, 19, syscall));
            for (offset, value) in [(20, 0), (16, fd), (28, 0), (24, pointer), (36, 0), (32, 1)] {
                bpf.extend([
                    (0x20, 0, 0, offset),
                    (0x15, 1, 0, value),
                    (0x06, 0, 0, 0x80000000),
                ]);
            }
            bpf.push((0x06, 0, 0, 0x7fff0000));
        }
    }
    if program.secret_equal {
        // Exact paired authority: fd0/candidate byte or fd3/expected byte.
        // Read-only branch: 4 common checks, 1 fd0 dispatch, 13 candidate
        // instructions, 2 exact fd3 checks, 13 expected instructions.
        bpf.push((0x15, 0, 33, 0));
        bpf.extend([
            (0x20, 0, 0, 20),
            (0x15, 1, 0, 0),
            (0x06, 0, 0, 0x80000000),
            (0x20, 0, 0, 16),
        ]);
        bpf.push((0x15, 0, 13, 0));
        for (offset, value) in [(28, 0), (24, u32::MAX - 1), (36, 0), (32, 1)] {
            bpf.extend([
                (0x20, 0, 0, offset),
                (0x15, 1, 0, value),
                (0x06, 0, 0, 0x80000000),
            ]);
        }
        bpf.push((0x06, 0, 0, 0x7fff0000));
        bpf.extend([(0x15, 1, 0, 3), (0x06, 0, 0, 0x80000000)]);
        for (offset, value) in [(28, 0), (24, u32::MAX - 2), (36, 0), (32, 1)] {
            bpf.extend([
                (0x20, 0, 0, offset),
                (0x15, 1, 0, value),
                (0x06, 0, 0, 0x80000000),
            ]);
        }
        bpf.push((0x06, 0, 0, 0x7fff0000));
    }
    if program.input_decimal {
        // Nonmatching read dispatch preserves syscall number in accumulator.
        // Six exact dword checks for fd, pointer and count; any mismatch kills.
        bpf.push((0x15, 0, 19, 0));
        for (offset, value) in [(20, 0), (16, 0), (28, 0), (24, u32::MAX), (36, 0), (32, 1)] {
            bpf.extend([
                (0x20, 0, 0, offset),
                (0x15, 1, 0, value),
                (0x06, 0, 0, 0x80000000),
            ]);
        }
        bpf.push((0x06, 0, 0, 0x7fff0000));
    }
    if program.stdout {
        bpf.extend([
            (0x15, 8, 0, 60),
            (0x15, 1, 0, 1),
            (0x06, 0, 0, 0x80000000),
            // args[0] begins at offset 16; high dword at byte 20 (little endian).
            (0x20, 0, 0, 20),
            (0x15, 1, 0, 0),
            (0x06, 0, 0, 0x80000000),
            (0x20, 0, 0, 16),
            (0x15, 1, 0, 1),
            (0x06, 0, 0, 0x80000000),
            (0x06, 0, 0, 0x7fff0000),
        ]);
    } else {
        bpf.extend([
            (0x15, 1, 0, 60),
            (0x06, 0, 0, 0x80000000),
            (0x06, 0, 0, 0x7fff0000),
        ])
    }
    for (code, jt, jf, k) in &bpf {
        if program.html_text && *code == 0x15 && (*k == u32::MAX - 3 || *k == u32::MAX - 4) {
            let symbol = if *k == u32::MAX - 3 {
                ".Lhtml_read_byte"
            } else {
                ".Lhtml_write_byte"
            };
            writeln!(
                g.out,
                "  .short {code}\n  .byte {jt}, {jf}\n  .long {symbol}"
            )
            .unwrap();
        } else if program.secret_equal
            && *code == 0x15
            && (*k == u32::MAX - 1 || *k == u32::MAX - 2)
        {
            let symbol = if *k == u32::MAX - 1 {
                ".Lsecret_candidate_byte"
            } else {
                ".Lsecret_expected_byte"
            };
            writeln!(
                g.out,
                "  .short {code}\n  .byte {jt}, {jf}\n  .long {symbol}"
            )
            .unwrap();
        } else if program.input_decimal && *code == 0x15 && *k == u32::MAX {
            // Trusted static GNU linker places the fixed symbol below 4GiB;
            // an unrepresentable address fails relocation, and high dword 0
            // is separately enforced in the filter.
            writeln!(
                g.out,
                "  .short {code}\n  .byte {jt}, {jf}\n  .long .Linput_byte"
            )
            .unwrap();
        } else {
            writeln!(g.out, "  .short {code}\n  .byte {jt}, {jf}\n  .long {k}").unwrap();
        }
    }
    writeln!(
        g.out,
        ".balign 8\n.Lseccomp_program:\n  .short {}\n  .zero 6\n  .quad .Lseccomp_filter",
        bpf.len()
    )
    .unwrap();
    if let Some(layout) = &program.gc_layout {
        g.out.push_str(".Lgc_root_types:\n  .byte ");
        writeln!(
            g.out,
            "{}",
            layout
                .roots
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
        .unwrap();
        g.out.push_str(".Lgc_descriptors:\n  .byte 0, ");
        writeln!(
            g.out,
            "{}",
            layout
                .types
                .iter()
                .map(|(_, p)| match p {
                    Primitive::Bool => 1,
                    Primitive::Integer(i) => i.bits + if i.signed { 128 } else { 0 },
                    Primitive::String => unreachable!("sealed GC type"),
                })
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )
        .unwrap();
    }
    if program.stdout {
        g.out.push_str(".Lnewline:\n  .byte 10\n.Ltrue:\n  .byte 116, 114, 117, 101, 10\n.Lfalse:\n  .byte 102, 97, 108, 115, 101, 10\n");
    }
    for (i, s) in g.strings.iter().enumerate() {
        writeln!(
            g.out,
            ".balign 8\n.Lstr{i}:\n  .quad {}",
            s.as_bytes().len()
        )
        .unwrap();
        for chunk in s.as_bytes().chunks(32) {
            let bytes = chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(g.out, "  .byte {bytes}").unwrap();
        }
    }
    if g.arena_used {
        g.out.push_str("\n.section .bss\n.balign 8\n.Larena_data:\n  .zero 1024\n.Larena_occupied:\n  .zero 128\n");
    }
    if program.heap_pages.is_some() {
        g.out
            .push_str("\n.section .bss\n.balign 8\n.Lheap_base:\n  .quad 0\n");
    }
    if program.gc_pages.is_some() {
        g.out.push_str(
            "\n.section .bss\n.balign 8\n.Lgc_base:\n  .quad 0\n.Lgc_roots:\n  .zero 512\n",
        );
    }
    g.out.push_str(".section .note.GNU-stack,\"\",@progbits\n");
    g.out
}

/// Emit only a database handler already checked against the closed IR
/// whitelist, using the ordinary native function ABI and checked operations.
/// The broker child provides startup, sandbox and arithmetic failure labels.
pub(crate) fn db_handler_fragment(handler: &crate::db::CheckedHandler) -> String {
    closed_native_function_fragment(handler.function())
}
/// Ordinary single-function native emission after closed IR validation by
/// the profile-specific checker; caller supplies the arithmetic failure label.
pub(crate) fn closed_native_function_fragment(function: &ir::Function) -> String {
    closed_native_graph_fragment(std::slice::from_ref(function))
}
pub(crate) fn closed_native_graph_fragment(functions: &[ir::Function]) -> String {
    let mut g = Generator {
        out: String::from("\n.section .text\n"),
        strings: vec![],
        label: 0,
        depth: 0,
        exit: String::new(),
        scratch_next: 0,
        scratch_end: 0,
        hidden_return: None,
        arena_used: false,
        throwing: vec![false; functions.len()],
        exception_target: None,
        exception_exit: None,
        current_throws: false,
        return_target: None,
        frame_arena_slots: vec![],
        frame_heap_slots: vec![],
    };
    for (i, function) in functions.iter().enumerate() {
        g.function(i, function);
    }
    assert!(
        g.strings.is_empty() && !g.arena_used,
        "validated handler cannot use native runtime authority"
    );
    g.out
}
pub(crate) fn db_calculation_fragments(handlers: &[crate::db::CheckedHandler]) -> String {
    let mut g = Generator {
        out: String::from("\n.section .text\n"),
        strings: vec![],
        label: 0,
        depth: 0,
        exit: String::new(),
        scratch_next: 0,
        scratch_end: 0,
        hidden_return: None,
        arena_used: false,
        throwing: vec![false; handlers.len()],
        exception_target: None,
        exception_exit: None,
        current_throws: false,
        return_target: None,
        frame_arena_slots: vec![],
        frame_heap_slots: vec![],
    };
    for (i, handler) in handlers.iter().enumerate() {
        g.function(i, handler.function());
    }
    assert!(
        g.strings.is_empty() && !g.arena_used,
        "validated handler cannot use native runtime authority"
    );
    g.out
}

#[derive(Clone)]
struct UnwindTarget {
    label: String,
    slots: std::ops::Range<usize>,
}
struct Generator {
    out: String,
    strings: Vec<String>,
    label: usize,
    depth: usize,
    exit: String,
    scratch_next: usize,
    scratch_end: usize,
    hidden_return: Option<usize>,
    arena_used: bool,
    throwing: Vec<bool>,
    exception_target: Option<UnwindTarget>,
    exception_exit: Option<String>,
    current_throws: bool,
    return_target: Option<UnwindTarget>,
    frame_arena_slots: Vec<usize>,
    frame_heap_slots: Vec<usize>,
}
impl Generator {
    fn emit(&mut self, s: &str) {
        writeln!(self.out, "  {s}").unwrap();
    }
    fn label(&mut self) -> String {
        let n = self.label;
        self.label += 1;
        format!(".Lbody{n}")
    }
    fn mark(&mut self, label: &str) {
        writeln!(self.out, "{label}:").unwrap();
    }
    fn push(&mut self, reg: &str) {
        self.emit(&format!("push {reg}"));
        self.depth += 1;
    }
    fn pop(&mut self, reg: &str) {
        self.emit(&format!("pop {reg}"));
        self.depth -= 1;
    }
    fn call(&mut self, label: &str) {
        // At each function body after the frame allocation rsp is 16-byte
        // aligned. Intermediate values consume 8-byte stack slots.
        let pad = self.depth % 2 == 1;
        if pad {
            self.emit("sub rsp, 8")
        }
        self.emit(&format!("call {label}"));
        if pad {
            self.emit("add rsp, 8")
        }
    }
    /// Local logical slots count down from RBP, while each aggregate's
    /// actual contiguous memory layout counts up from its lowest address.
    fn frame_mem(slot: usize, words: usize, offset: usize) -> String {
        assert!(offset < words);
        format!("[rbp - {}]", 8 * (slot + words - offset))
    }
    fn copy_to_frame(&mut self, src: &str, slot: usize, words: usize, offset: usize, count: usize) {
        assert!(offset + count <= words);
        // All user aggregate values are at disjoint stack locations, except
        // self-rebinding which can copy exactly the same region. No references
        // or overlapping subobject assignments are expressible.
        for i in 0..count {
            self.emit(&format!("mov r10, QWORD PTR [{src} + {}]", 8 * i));
            self.emit(&format!(
                "mov QWORD PTR {}, r10",
                Self::frame_mem(slot, words, offset + i)
            ));
        }
    }
    fn scratch(&mut self, words: usize) -> usize {
        let slot = self.scratch_next;
        self.scratch_next += words;
        assert!(
            self.scratch_next <= self.scratch_end,
            "aggregate frame plan underestimated scratch"
        );
        slot
    }
    fn function(&mut self, id: usize, f: &ir::Function) {
        self.depth = 0;
        self.exit = self.label();
        self.current_throws = !f.throws.is_empty();
        self.exception_exit = if self.current_throws {
            Some(self.label())
        } else {
            None
        };
        self.exception_target = self.exception_exit.clone().map(|label| UnwindTarget {
            label,
            slots: 0..f.locals,
        });
        self.return_target = None;
        self.frame_arena_slots = f.arena_slots.clone();
        self.frame_heap_slots = f.heap_slots.clone();
        let mut owned_slots = f.arena_slots.clone();
        owned_slots.extend(&f.heap_slots);
        owned_slots.sort_unstable();
        self.hidden_return = if f.result.aggregate() {
            Some(f.locals)
        } else {
            None
        };
        self.scratch_next = f.locals + usize::from(self.hidden_return.is_some());
        self.scratch_end = self.scratch_next + f.scratch;
        self.mark(&format!(".Lfn{id}"));
        self.emit("push rbp");
        self.emit("mov rbp, rsp");
        let frame = ((self.scratch_end * 8 + 15) / 16) * 16;
        if frame > 0 {
            self.emit(&format!("sub rsp, {frame}"))
        }
        for slot in &owned_slots {
            self.emit(&format!(
                "mov QWORD PTR {}, 0",
                Self::frame_mem(*slot, 1, 0)
            ));
        }
        if let Some(slot) = self.hidden_return {
            // Hidden return pointer is a compiler-generated caller destination.
            self.emit(&format!(
                "mov QWORD PTR {}, rdi",
                Self::frame_mem(slot, 1, 0)
            ));
        }
        let mut slot = 0;
        for (ty, reg) in f
            .args
            .iter()
            .zip(ARGS.iter().skip(usize::from(self.hidden_return.is_some())))
        {
            if ty.aggregate() {
                // Copy into the callee's own frame before executing its body.
                // r10 is scratch; all incoming parameter registers survive.
                self.copy_to_frame(reg, slot, ty.words(), 0, ty.words());
            } else {
                self.emit(&format!(
                    "mov QWORD PTR {}, {reg}",
                    Self::frame_mem(slot, 1, 0)
                ))
            }
            slot += ty.words();
        }
        if let Some(predicate) = &f.requires {
            // Always guard at callee entry, not merely known call sites. All
            // immutable parameter slots now contain canonical typed values.
            self.expr(predicate);
            self.emit("test rax, rax");
            self.emit("jz .Lcontract_fail");
        }
        self.stmts(&f.body);
        if f.result == Type::Unit {
            self.emit("xor eax, eax");
            if self.current_throws {
                self.emit("xor edx, edx");
            }
        } else {
            self.emit("ud2")
        }
        let end = self.exit.clone();
        self.mark(&end);
        if !owned_slots.is_empty() {
            self.push("rax");
            for slot in owned_slots.iter().rev() {
                self.drop_slot(*slot);
            }
            self.pop("rax");
            // The normal epilogue never propagates an error; arena release
            // uses RDX as scratch, so reestablish the success status.
            if self.current_throws {
                self.emit("xor edx, edx");
            }
        }
        self.emit("leave");
        self.emit("ret");
        if let Some(exception_exit) = self.exception_exit.clone() {
            self.mark(&exception_exit);
            let valid = self.label();
            for tag in &f.throws {
                self.emit(&format!("cmp rdx, {tag}"));
                self.emit(&format!("je {valid}"));
            }
            self.emit("ud2");
            self.mark(&valid);
            self.emit("leave");
            self.emit("ret");
        }
        assert_eq!(self.depth, 0, "internal unbalanced expression stack");
        assert_eq!(
            self.scratch_next, self.scratch_end,
            "aggregate frame plan must match emitted temps"
        );
    }
    fn drop_slot(&mut self, slot: usize) {
        let heap = self.frame_heap_slots.contains(&slot);
        if !heap {
            self.arena_used = true;
        }
        let mem = Self::frame_mem(slot, 1, 0);
        let skip = self.label();
        self.emit(&format!("mov rdi, QWORD PTR {mem}"));
        self.emit("test rdi, rdi");
        self.emit(&format!("jz {skip}"));
        self.emit(&format!("mov QWORD PTR {mem}, 0"));
        self.call(if heap {
            ".Lheap_release"
        } else {
            ".Larena_extract"
        });
        self.mark(&skip);
    }
    // Exception jumps leave the ordinary typed expression evaluation path.
    // All transient machine-stack operands are discarded. Catch blocks and
    // exceptional function epilogues are always statement-level depth zero.
    fn unwind_slots(&mut self, range: &std::ops::Range<usize>) {
        let mut slots = self
            .frame_arena_slots
            .iter()
            .chain(&self.frame_heap_slots)
            .copied()
            .filter(|slot| range.contains(slot))
            .collect::<Vec<_>>();
        slots.sort_unstable_by(|a, b| b.cmp(a));
        if !slots.is_empty() {
            self.push("rax");
            self.push("rdx");
            for slot in slots {
                self.drop_slot(slot);
            }
            self.pop("rdx");
            self.pop("rax");
        }
    }
    fn exception_jump(&mut self) {
        // Actual exception path discards pending operand pushes. Use depth
        // zero for cleanup calls' alignment; restore emitter's depth for
        // the still-to-be-generated ordinary continuation.
        let saved = self.depth;
        if saved > 0 {
            self.emit(&format!("add rsp, {}", saved * 8));
        }
        self.depth = 0;
        if let Some(target) = self.exception_target.clone() {
            self.unwind_slots(&target.slots);
            self.emit(&format!("jmp {}", target.label));
        } else {
            self.emit("ud2");
        }
        self.depth = saved;
    }
    fn return_jump(&mut self) {
        assert_eq!(self.depth, 0);
        if self.current_throws {
            self.emit("xor edx, edx");
        }
        if let Some(target) = self.return_target.clone() {
            self.unwind_slots(&target.slots);
            self.emit(&format!("jmp {}", target.label));
        } else {
            self.emit(&format!("jmp {}", self.exit));
        }
    }
    fn try_finally(
        &mut self,
        body: &[ir::Stmt],
        catches: &[ir::CatchArm],
        f: &ir::Finalizer,
        range: &std::ops::Range<usize>,
    ) {
        assert_eq!(self.depth, 0);
        let handler = self.label();
        let end = self.label();
        let run = self.label();
        let on_return = self.label();
        let on_error = self.label();
        let resume_return = self.label();
        let resume_error = self.label();
        let kind = Self::frame_mem(f.kind_slot, 1, 0);
        let payload = Self::frame_mem(f.payload_slot, 1, 0);
        let tag = Self::frame_mem(f.tag_slot, 1, 0);
        let outer_exception = self.exception_target.replace(UnwindTarget {
            label: handler.clone(),
            slots: range.clone(),
        });
        let outer_return = self.return_target.replace(UnwindTarget {
            label: on_return.clone(),
            slots: range.clone(),
        });
        self.stmts(body);
        self.emit(&format!("mov QWORD PTR {kind}, 0"));
        self.emit(&format!("jmp {run}"));
        self.mark(&handler);
        let labels = catches.iter().map(|_| self.label()).collect::<Vec<_>>();
        for (c, label) in catches.iter().zip(&labels) {
            self.emit(&format!("cmp rdx, {}", c.tag));
            self.emit(&format!("je {label}"));
        }
        self.emit(&format!("jmp {on_error}"));
        self.exception_target = Some(UnwindTarget {
            label: on_error.clone(),
            slots: range.clone(),
        });
        for (c, label) in catches.iter().zip(&labels) {
            self.mark(label);
            if let Some(slot) = c.binding {
                self.emit(&format!(
                    "mov QWORD PTR {}, rax",
                    Self::frame_mem(slot, 1, 0)
                ));
            }
            self.stmts(&c.body);
            self.emit(&format!("mov QWORD PTR {kind}, 0"));
            self.emit(&format!("jmp {run}"));
        }
        self.mark(&on_return);
        self.emit(&format!("mov QWORD PTR {payload}, rax"));
        self.emit(&format!("mov QWORD PTR {kind}, 1"));
        self.emit(&format!("jmp {run}"));
        self.mark(&on_error);
        self.emit(&format!("mov QWORD PTR {payload}, rax"));
        self.emit(&format!("mov QWORD PTR {tag}, rdx"));
        self.emit(&format!("mov QWORD PTR {kind}, 2"));
        self.mark(&run);
        // A finalizer is statically non-escaping. Its own nested handlers
        // can run, but an unexpected uncaught status cannot replace pending
        // control flow or be caught by an outer handler.
        self.exception_target = None;
        self.return_target = None;
        self.stmts(&f.body);
        self.exception_target = outer_exception;
        self.return_target = outer_return;
        self.emit(&format!("cmp QWORD PTR {kind}, 0"));
        self.emit(&format!("je {end}"));
        self.emit(&format!("cmp QWORD PTR {kind}, 1"));
        self.emit(&format!("je {resume_return}"));
        self.emit(&format!("cmp QWORD PTR {kind}, 2"));
        self.emit(&format!("je {resume_error}"));
        self.emit("ud2");
        self.mark(&resume_return);
        self.emit(&format!("mov rax, QWORD PTR {payload}"));
        self.return_jump();
        self.mark(&resume_error);
        self.emit(&format!("mov rax, QWORD PTR {payload}"));
        self.emit(&format!("mov rdx, QWORD PTR {tag}"));
        self.exception_jump();
        self.mark(&end);
    }
    fn stmts(&mut self, stmts: &[ir::Stmt]) {
        for s in stmts {
            match s {
                ir::Stmt::Throw(tag, value) => {
                    self.expr(value);
                    self.emit(&format!("mov rdx, {tag}"));
                    self.exception_jump();
                }
                ir::Stmt::Try(body, catches, Some(finally), range) => {
                    self.try_finally(body, catches, finally, range)
                }
                ir::Stmt::Try(body, catches, None, range) => {
                    assert_eq!(self.depth, 0);
                    let handler = self.label();
                    let end = self.label();
                    let outer = self.exception_target.replace(UnwindTarget {
                        label: handler.clone(),
                        slots: range.clone(),
                    });
                    self.stmts(body);
                    self.emit(&format!("jmp {end}"));
                    self.exception_target = outer;
                    self.mark(&handler);
                    let labels = catches.iter().map(|_| self.label()).collect::<Vec<_>>();
                    for (c, label) in catches.iter().zip(&labels) {
                        self.emit(&format!("cmp rdx, {}", c.tag));
                        self.emit(&format!("je {label}"));
                    }
                    self.exception_jump();
                    for (c, label) in catches.iter().zip(&labels) {
                        self.mark(label);
                        if let Some(slot) = c.binding {
                            self.emit(&format!(
                                "mov QWORD PTR {}, rax",
                                Self::frame_mem(slot, 1, 0)
                            ));
                        }
                        self.stmts(&c.body);
                        self.emit(&format!("jmp {end}"));
                    }
                    self.mark(&end);
                }
                ir::Stmt::Store(slot, e) => {
                    self.expr(e);
                    if e.ty.arena() || e.ty.heap() {
                        self.push("rax");
                        self.drop_slot(*slot);
                        self.pop("rax");
                        self.emit(&format!(
                            "mov QWORD PTR {}, rax",
                            Self::frame_mem(*slot, 1, 0)
                        ));
                    } else if e.ty.aggregate() {
                        self.copy_to_frame("rax", *slot, e.ty.words(), 0, e.ty.words())
                    } else {
                        self.emit(&format!(
                            "mov QWORD PTR {}, rax",
                            Self::frame_mem(*slot, 1, 0)
                        ))
                    }
                }
                ir::Stmt::DropArenaSlots(slots) => {
                    for slot in slots {
                        self.drop_slot(*slot);
                    }
                }
                ir::Stmt::StoreRef(slot, e) => {
                    self.expr(e);
                    // Load the trusted pointer AFTER RHS evaluation; calls
                    // may clobber registers but cannot rebind the reference.
                    self.emit(&format!(
                        "mov rdx, QWORD PTR {}",
                        Self::frame_mem(*slot, 1, 0)
                    ));
                    if e.ty.aggregate() {
                        for i in 0..e.ty.words() {
                            self.emit(&format!("mov r10, QWORD PTR [rax + {}]", 8 * i));
                            self.emit(&format!("mov QWORD PTR [rdx + {}], r10", 8 * i));
                        }
                    } else {
                        self.emit("mov QWORD PTR [rdx], rax");
                    }
                }
                ir::Stmt::Expr(e) => self.expr(e),
                ir::Stmt::Return(e) => {
                    if let Some(e) = e {
                        self.expr(e);
                        if e.ty.aggregate() {
                            let slot = self
                                .hidden_return
                                .expect("aggregate return must have caller destination");
                            self.emit(&format!(
                                "mov rdx, QWORD PTR {}",
                                Self::frame_mem(slot, 1, 0)
                            ));
                            // Copy the whole initialized result to caller memory
                            // before leave. Never return a pointer into this frame.
                            for i in 0..e.ty.words() {
                                self.emit(&format!("mov r10, QWORD PTR [rax + {}]", 8 * i));
                                self.emit(&format!("mov QWORD PTR [rdx + {}], r10", 8 * i));
                            }
                            self.emit("xor eax, eax");
                        }
                    } else {
                        self.emit("xor eax, eax")
                    };
                    self.return_jump()
                }
                ir::Stmt::If(c, y, n) => {
                    let otherwise = self.label();
                    let end = self.label();
                    self.expr(c);
                    self.emit("test rax, rax");
                    self.emit(&format!("jz {otherwise}"));
                    self.stmts(y);
                    self.emit(&format!("jmp {end}"));
                    self.mark(&otherwise);
                    self.stmts(n);
                    self.mark(&end);
                }
                ir::Stmt::While(c, b) => {
                    let start = self.label();
                    let end = self.label();
                    self.mark(&start);
                    self.expr(c);
                    self.emit("test rax, rax");
                    self.emit(&format!("jz {end}"));
                    self.stmts(b);
                    self.emit(&format!("jmp {start}"));
                    self.mark(&end);
                }
                ir::Stmt::Match(value, arms) => {
                    // One evaluation, a tag-only dispatch, no payload access
                    // until the corresponding tag has been checked.
                    self.expr(value);
                    let end = self.label();
                    let labels = arms.iter().map(|_| self.label()).collect::<Vec<_>>();
                    for (arm, label) in arms.iter().zip(&labels) {
                        self.emit(&format!("cmp QWORD PTR [rax], {}", arm.tag));
                        self.emit(&format!("je {label}"));
                    }
                    // An invalid tag is not expressible in safe source; fail
                    // closed if an internal representation is corrupted.
                    self.emit("ud2");
                    for (arm, label) in arms.iter().zip(&labels) {
                        self.mark(label);
                        for bind in &arm.binds {
                            if bind.ty.aggregate() {
                                self.emit(&format!("lea rdx, [rax + {}]", 8 * bind.offset));
                                self.copy_to_frame(
                                    "rdx",
                                    bind.slot,
                                    bind.ty.words(),
                                    0,
                                    bind.ty.words(),
                                );
                            } else {
                                self.emit(&format!(
                                    "mov r10, QWORD PTR [rax + {}]",
                                    8 * bind.offset
                                ));
                                self.emit(&format!(
                                    "mov QWORD PTR {}, r10",
                                    Self::frame_mem(bind.slot, 1, 0)
                                ));
                            }
                        }
                        // All payload copies occur before user code may rebind
                        // the original matched variable.
                        self.stmts(&arm.body);
                        self.emit(&format!("jmp {end}"));
                    }
                    self.mark(&end);
                }
            }
        }
    }
    /// RAX contains the canonical full-width result. Native overflow is
    /// checked by the producer; enforce the declared width here.
    fn check_range(&mut self, i: Integer) {
        if i.bits == 64 {
            return;
        }
        if i.signed {
            self.emit(&format!("mov rdx, {}", i.min()));
            self.emit("cmp rax, rdx");
            self.emit("jl .Larithmetic_fail");
            self.emit(&format!("mov rdx, {}", i.max()));
            self.emit("cmp rax, rdx");
            self.emit("jg .Larithmetic_fail");
        } else {
            self.emit(&format!("mov rdx, {}", i.max()));
            self.emit("cmp rax, rdx");
            self.emit("ja .Larithmetic_fail");
        }
    }
    /// Convert the mathematical value, never truncate or reinterpret. The
    /// unsigned->signed check treats a set high bit as a large unsigned value.
    fn checked_conversion(&mut self, from: Integer, to: Integer) {
        if from == to {
            return;
        }
        match (from.signed, to.signed) {
            (true, true) | (false, false) => {
                if to.bits < from.bits {
                    self.check_range(to);
                }
            }
            (true, false) => {
                self.emit("test rax, rax");
                self.emit("js .Larithmetic_fail");
                self.check_range(to);
            }
            (false, true) => {
                self.emit(&format!("mov rdx, {}", to.max()));
                self.emit("cmp rax, rdx");
                self.emit("ja .Larithmetic_fail");
            }
        }
    }
    fn expr(&mut self, e: &ir::Expr) {
        use ir::ExprKind as E;
        match &e.kind {
            E::Int(n) => self.emit(&format!("mov rax, {n:#x}")),
            E::Bool(b) => self.emit(if *b { "mov eax, 1" } else { "xor eax, eax" }),
            E::String(s) => {
                let idx = if let Some(i) = self.strings.iter().position(|x| x == s) {
                    i
                } else {
                    let i = self.strings.len();
                    self.strings.push(s.clone());
                    i
                };
                self.emit(&format!("lea rax, [rip + .Lstr{idx}]"));
            }
            E::Local(slot) => {
                if e.ty.aggregate() {
                    self.emit(&format!(
                        "lea rax, {}",
                        Self::frame_mem(*slot, e.ty.words(), 0)
                    ))
                } else {
                    self.emit(&format!(
                        "mov rax, QWORD PTR {}",
                        Self::frame_mem(*slot, 1, 0)
                    ))
                }
            }
            E::HeapAllocate(value) => {
                self.expr(value);
                if !value.ty.aggregate() {
                    let temp = self.scratch(1);
                    self.emit(&format!(
                        "mov QWORD PTR {}, rax",
                        Self::frame_mem(temp, 1, 0)
                    ));
                    self.emit(&format!("lea rax, {}", Self::frame_mem(temp, 1, 0)));
                }
                self.emit("mov rdi, rax");
                self.emit(&format!("mov esi, {}", value.ty.words()));
                self.call(".Lheap_allocate");
            }
            E::HeapUnbox(value) => {
                self.expr(value);
                let words = e.ty.words();
                let temp = self.scratch(words);
                self.emit("mov rdi, rax");
                self.emit(&format!("lea rsi, {}", Self::frame_mem(temp, words, 0)));
                self.emit(&format!("mov edx, {words}"));
                self.call(".Lheap_consume");
                if e.ty.aggregate() {
                    self.emit(&format!("lea rax, {}", Self::frame_mem(temp, words, 0)));
                } else {
                    self.emit(&format!(
                        "mov rax, QWORD PTR {}",
                        Self::frame_mem(temp, words, 0)
                    ));
                }
            }
            E::HeapVecAllocate {
                capacity,
                descriptor,
            } => {
                assert!((1..=61).contains(capacity));
                let words = usize::from(*capacity) + 3;
                let temp = self.scratch(words);
                // Initialize every occupied word, including spare elements.
                for i in 0..words {
                    self.emit(&format!(
                        "mov QWORD PTR {}, 0",
                        Self::frame_mem(temp, words, i)
                    ));
                }
                self.emit(&format!(
                    "mov rax, {:#x}",
                    0x58454f5645430000u64 | u64::from(*descriptor)
                ));
                self.emit(&format!(
                    "mov QWORD PTR {}, rax",
                    Self::frame_mem(temp, words, 0)
                ));
                self.emit(&format!(
                    "mov QWORD PTR {}, {capacity}",
                    Self::frame_mem(temp, words, 2)
                ));
                self.emit(&format!("lea rdi, {}", Self::frame_mem(temp, words, 0)));
                self.emit(&format!("mov esi, {words}"));
                self.call(".Lheap_allocate");
            }
            E::HeapVecOp {
                slot,
                descriptor,
                op,
                operands,
            } => {
                use ir::VecOp as V;
                // Evaluate all scalar operands left-to-right before loading
                // target. A nested pop may change length; final helper sees
                // current layout/length and checks the full index against it.
                let expected = match op {
                    V::Len | V::Capacity | V::Pop => 0,
                    V::At | V::Push => 1,
                    V::Set => 2,
                };
                assert_eq!(operands.len(), expected);
                for value in operands {
                    self.expr(value);
                    self.push("rax");
                }
                if operands.len() == 2 {
                    self.pop("rdx");
                }
                if !operands.is_empty() {
                    self.pop("rsi");
                }
                self.emit(&format!(
                    "mov rdi, QWORD PTR {}",
                    Self::frame_mem(*slot, 1, 0)
                ));
                self.emit(&format!("mov ecx, {descriptor}"));
                self.call(match op {
                    V::Len => ".Lheap_vec_len",
                    V::Capacity => ".Lheap_vec_capacity",
                    V::At => ".Lheap_vec_at",
                    V::Push => ".Lheap_vec_push",
                    V::Set => ".Lheap_vec_set",
                    V::Pop => ".Lheap_vec_pop",
                });
            }
            E::HeapPeek(slot) => {
                let words = e.ty.words();
                let temp = self.scratch(words);
                self.emit(&format!(
                    "mov rdi, QWORD PTR {}",
                    Self::frame_mem(*slot, 1, 0)
                ));
                self.emit(&format!("lea rsi, {}", Self::frame_mem(temp, words, 0)));
                self.emit(&format!("mov edx, {words}"));
                self.call(".Lheap_peek");
                if e.ty.aggregate() {
                    self.emit(&format!("lea rax, {}", Self::frame_mem(temp, words, 0)));
                } else {
                    self.emit(&format!(
                        "mov rax, QWORD PTR {}",
                        Self::frame_mem(temp, words, 0)
                    ));
                }
            }
            E::HeapReplace { slot, value } => {
                // RHS runs once, before loading target. Aggregate results are
                // already initialized frame values; scalar gets a private word.
                self.expr(value);
                if !value.ty.aggregate() {
                    let temp = self.scratch(1);
                    self.emit(&format!(
                        "mov QWORD PTR {}, rax",
                        Self::frame_mem(temp, 1, 0)
                    ));
                    self.emit(&format!("lea rax, {}", Self::frame_mem(temp, 1, 0)));
                }
                self.emit("mov rsi, rax");
                self.emit(&format!(
                    "mov rdi, QWORD PTR {}",
                    Self::frame_mem(*slot, 1, 0)
                ));
                self.emit(&format!("mov edx, {}", value.ty.words()));
                self.call(".Lheap_replace");
                self.emit("xor eax, eax");
            }
            E::ArenaAllocate(value) => {
                self.arena_used = true;
                self.expr(value);
                self.emit("mov rdi, rax");
                self.call(".Larena_allocate");
            }
            E::ArenaExtract(value) | E::ArenaDrop(value) => {
                self.arena_used = true;
                self.expr(value);
                self.emit("mov rdi, rax");
                self.call(".Larena_extract");
                if matches!(&e.kind, E::ArenaDrop(_)) {
                    self.emit("xor eax, eax");
                }
            }
            E::MoveLocal(slot) => {
                self.emit(&format!(
                    "mov rax, QWORD PTR {}",
                    Self::frame_mem(*slot, 1, 0)
                ));
                self.emit(&format!(
                    "mov QWORD PTR {}, 0",
                    Self::frame_mem(*slot, 1, 0)
                ));
            }
            E::Borrow { slot, .. } => {
                let Type::Reference { pointee, .. } = &e.ty else {
                    unreachable!("borrow typed as reference");
                };
                self.emit(&format!(
                    "lea rax, {}",
                    Self::frame_mem(*slot, pointee.words(), 0)
                ));
            }
            E::Deref(slot) => {
                self.emit(&format!(
                    "mov rax, QWORD PTR {}",
                    Self::frame_mem(*slot, 1, 0)
                ));
                if e.ty.aggregate() {
                    let temp = self.scratch(e.ty.words());
                    self.copy_to_frame("rax", temp, e.ty.words(), 0, e.ty.words());
                    self.emit(&format!(
                        "lea rax, {}",
                        Self::frame_mem(temp, e.ty.words(), 0)
                    ));
                } else {
                    self.emit("mov rax, QWORD PTR [rax]");
                }
            }
            E::Construct(fields) => {
                let words = e.ty.words();
                let slot = self.scratch(words);
                for (offset, value) in fields {
                    self.expr(value);
                    if value.ty.aggregate() {
                        self.copy_to_frame("rax", slot, words, *offset, value.ty.words())
                    } else {
                        self.emit(&format!(
                            "mov QWORD PTR {}, rax",
                            Self::frame_mem(slot, words, *offset)
                        ))
                    }
                }
                self.emit(&format!("lea rax, {}", Self::frame_mem(slot, words, 0)));
            }
            E::EnumConstruct { tag, fields } => {
                let words = e.ty.words();
                let slot = self.scratch(words);
                // Always initialize the entire fixed-size value, not just the
                // active variant payload. Inactive words are inert zero bits;
                // source-level code cannot read them.
                for i in 0..words {
                    self.emit(&format!(
                        "mov QWORD PTR {}, 0",
                        Self::frame_mem(slot, words, i)
                    ))
                }
                self.emit(&format!(
                    "mov QWORD PTR {}, {tag}",
                    Self::frame_mem(slot, words, 0)
                ));
                for (offset, value) in fields {
                    self.expr(value);
                    if value.ty.aggregate() {
                        self.copy_to_frame("rax", slot, words, *offset, value.ty.words())
                    } else {
                        self.emit(&format!(
                            "mov QWORD PTR {}, rax",
                            Self::frame_mem(slot, words, *offset)
                        ))
                    }
                }
                self.emit(&format!("lea rax, {}", Self::frame_mem(slot, words, 0)));
            }
            E::Index { base, index } => {
                let Type::Array { len, element } = &base.ty else {
                    unreachable!("typed array index")
                };
                let words = base.ty.words();
                // Snapshot the by-value base at its evaluation point, before
                // evaluating an arbitrary (possibly calling) index expression.
                let snapshot = self.scratch(words);
                self.expr(base);
                self.copy_to_frame("rax", snapshot, words, 0, words);
                self.expr(index);
                self.emit(&format!("cmp rax, {len}"));
                self.emit("jae .Larithmetic_fail");
                // This multiplication is bounded by the checked length (<=16)
                // and flattened array size (<=64 qwords).
                self.emit(&format!("imul rax, {}", element.words() * 8));
                self.emit(&format!("lea r10, {}", Self::frame_mem(snapshot, words, 0)));
                self.emit("add rax, r10");
                if !e.ty.aggregate() {
                    self.emit("mov rax, QWORD PTR [rax]");
                }
            }
            E::ArrayLength(base) => {
                let Type::Array { len, .. } = &base.ty else {
                    unreachable!("typed array length")
                };
                self.expr(base);
                self.emit(&format!("mov rax, {len}"));
            }
            E::Field(base, offset) => {
                self.expr(base);
                if e.ty.aggregate() {
                    self.emit(&format!("lea rax, [rax + {}]", 8 * offset))
                } else {
                    self.emit(&format!("mov rax, QWORD PTR [rax + {}]", 8 * offset))
                }
            }
            E::Call(id, args) => {
                // A result frame is allocated by the caller and lives for
                // the caller's activation. Aggregate args are immutable
                // pointers to caller-owned values; callee immediately copies.
                let result = if e.ty.aggregate() {
                    Some(self.scratch(e.ty.words()))
                } else {
                    None
                };
                for arg in args {
                    self.expr(arg);
                    // Snapshot by-value aggregates at their evaluation point.
                    // A later argument may call a function which mutates its
                    // owner through an exclusive call-scoped loan.
                    if arg.ty.aggregate() {
                        let temp = self.scratch(arg.ty.words());
                        self.copy_to_frame("rax", temp, arg.ty.words(), 0, arg.ty.words());
                        self.emit(&format!(
                            "lea rax, {}",
                            Self::frame_mem(temp, arg.ty.words(), 0)
                        ));
                    }
                    self.push("rax")
                }
                for reg in ARGS
                    .iter()
                    .skip(usize::from(result.is_some()))
                    .take(args.len())
                    .rev()
                {
                    self.pop(reg)
                }
                if let Some(slot) = result {
                    self.emit(&format!(
                        "lea rdi, {}",
                        Self::frame_mem(slot, e.ty.words(), 0)
                    ))
                }
                self.call(&format!(".Lfn{id}"));
                if self.throwing[*id] {
                    let success = self.label();
                    self.emit("test rdx, rdx");
                    self.emit(&format!("jz {success}"));
                    self.exception_jump();
                    self.mark(&success);
                }
                if let Some(slot) = result {
                    self.emit(&format!(
                        "lea rax, {}",
                        Self::frame_mem(slot, e.ty.words(), 0)
                    ))
                }
            }
            E::Print(arg) => {
                self.expr(arg);
                self.emit("mov rdi, rax");
                let routine = match &arg.ty {
                    Type::Primitive(Primitive::Integer(i)) if i.signed => ".Lprint_int",
                    Type::Primitive(Primitive::Integer(_)) => ".Lprint_uint",
                    Type::Primitive(Primitive::Bool) => ".Lprint_bool",
                    Type::Primitive(Primitive::String) => ".Lprint_string",
                    _ => unreachable!("type checker rejected nonprimitive print"),
                };
                self.call(routine);
                self.emit("xor eax, eax");
            }
            E::Convert { from, to, value } => {
                self.expr(value);
                self.checked_conversion(*from, *to);
            }
            E::NominalWrap(value) | E::NominalUnwrap(value) => {
                // Checked constructor/unwrap; native representation stays canonical.
                self.expr(value);
            }
            E::Unary(op, v) => {
                self.expr(v);
                match op {
                    Unary::Neg => {
                        self.emit("neg rax");
                        self.emit("jo .Larithmetic_fail");
                        self.check_range(v.ty.integer().expect("typed signed negation"));
                    }
                    Unary::Not => self.emit("xor rax, 1"),
                }
            }
            E::Binary(Bin::And, a, b) => {
                let end = self.label();
                self.expr(a);
                self.emit("test rax, rax");
                self.emit(&format!("jz {end}"));
                self.expr(b);
                self.mark(&end);
            }
            E::Binary(Bin::Or, a, b) => {
                let end = self.label();
                self.expr(a);
                self.emit("test rax, rax");
                self.emit(&format!("jnz {end}"));
                self.expr(b);
                self.mark(&end);
            }
            E::Binary(op, a, b) => {
                self.expr(a);
                self.push("rax");
                self.expr(b);
                self.pop("rcx");
                let integer = a.ty.integer();
                match op {
                    Bin::Add | Bin::Sub | Bin::Mul => {
                        let i = integer.expect("typed primitive arithmetic");
                        match op {
                            Bin::Add => {
                                self.emit("add rax, rcx");
                                self.emit(if i.signed {
                                    "jo .Larithmetic_fail"
                                } else {
                                    "jc .Larithmetic_fail"
                                });
                            }
                            Bin::Sub => {
                                self.emit("sub rcx, rax");
                                self.emit(if i.signed {
                                    "jo .Larithmetic_fail"
                                } else {
                                    "jc .Larithmetic_fail"
                                });
                                self.emit("mov rax, rcx");
                            }
                            Bin::Mul => {
                                if i.signed {
                                    self.emit("imul rax, rcx");
                                    self.emit("jo .Larithmetic_fail");
                                } else {
                                    // Full unsigned product RDX:RAX: disallow a nonzero upper limb.
                                    self.emit("mul rcx");
                                    self.emit("test rdx, rdx");
                                    self.emit("jnz .Larithmetic_fail");
                                }
                            }
                            _ => unreachable!(),
                        }
                        self.check_range(i);
                    }
                    Bin::Div | Bin::Rem => {
                        let i = integer.expect("typed primitive division");
                        self.emit("test rax, rax");
                        self.emit("jz .Larithmetic_fail");
                        self.emit("mov rsi, rax");
                        self.emit("mov rax, rcx");
                        if i.signed {
                            // Trap MIN/-1 at every width, including checked remainder.
                            let safe = self.label();
                            self.emit("cmp rsi, -1");
                            self.emit(&format!("jne {safe}"));
                            self.emit(&format!("mov rdx, {}", i.min()));
                            self.emit("cmp rax, rdx");
                            self.emit("je .Larithmetic_fail");
                            self.mark(&safe);
                            self.emit("cqo");
                            self.emit("idiv rsi");
                        } else {
                            self.emit("xor edx, edx");
                            self.emit("div rsi");
                        }
                        if *op == Bin::Rem {
                            self.emit("mov rax, rdx")
                        }
                        self.check_range(i);
                    }
                    Bin::Eq | Bin::Ne | Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge => {
                        self.emit("cmp rcx, rax");
                        let signed = integer.map(|i| i.signed).unwrap_or(true);
                        let cond = match op {
                            Bin::Eq => "sete",
                            Bin::Ne => "setne",
                            Bin::Lt => {
                                if signed {
                                    "setl"
                                } else {
                                    "setb"
                                }
                            }
                            Bin::Le => {
                                if signed {
                                    "setle"
                                } else {
                                    "setbe"
                                }
                            }
                            Bin::Gt => {
                                if signed {
                                    "setg"
                                } else {
                                    "seta"
                                }
                            }
                            Bin::Ge => {
                                if signed {
                                    "setge"
                                } else {
                                    "setae"
                                }
                            }
                            _ => unreachable!(),
                        };
                        self.emit(&format!("{cond} al"));
                        self.emit("movzx eax, al");
                    }
                    Bin::And | Bin::Or => unreachable!(),
                }
            }
        }
    }
}

// Trusted, small native console routines. Every output uses write(1,...),
// handles partial writes/EINTR and treats other errors as fatal (74).
// String representation is read-only [u64 byte_len][UTF-8 bytes].
const IO_RUNTIME: &str = r#"
.Lwrite_stdout:
  test rdx, rdx
  jz .Lwrite_done
.Lwrite_again:
  mov eax, 1
  mov edi, 1
  syscall
  cmp rax, -4
  je .Lwrite_again
  test rax, rax
  jle .Lio_fail
  cmp rax, rdx
  ja .Lio_fail
  add rsi, rax
  sub rdx, rax
  jnz .Lwrite_again
.Lwrite_done:
  ret

.Lprint_string:
  push rbp
  mov rbp, rsp
  mov rdx, QWORD PTR [rdi]
  lea rsi, [rdi + 8]
  call .Lwrite_stdout
  lea rsi, [rip + .Lnewline]
  mov edx, 1
  call .Lwrite_stdout
  leave
  ret

.Lprint_bool:
  test rdi, rdi
  jz .Lprint_false
  lea rsi, [rip + .Ltrue]
  mov edx, 5
  jmp .Lwrite_stdout
.Lprint_false:
  lea rsi, [rip + .Lfalse]
  mov edx, 6
  jmp .Lwrite_stdout

.Lprint_int:
  push rbp
  mov rbp, rsp
  sub rsp, 32
  mov rax, rdi
  xor r8d, r8d
  test rax, rax
  jns .Lprint_digits
  mov r8d, 1
  neg rax
  # For INT_MIN, neg leaves the bit pattern 2^63, interpreted as
  # unsigned magnitude by DIV below. This is intentional runtime behavior.
.Lprint_digits:
  lea rsi, [rbp - 1]
  mov BYTE PTR [rsi], 10
  mov r9d, 10
.Ldigit:
  xor edx, edx
  div r9
  add dl, 48
  dec rsi
  mov BYTE PTR [rsi], dl
  test rax, rax
  jnz .Ldigit
  test r8d, r8d
  jz .Ldigits_done
  dec rsi
  mov BYTE PTR [rsi], 45
.Ldigits_done:
  mov rdx, rbp
  sub rdx, rsi
  call .Lwrite_stdout
  leave
  ret

.Lprint_uint:
  push rbp
  mov rbp, rsp
  sub rsp, 32
  mov rax, rdi
  xor r8d, r8d
  jmp .Lprint_digits
"#;

// Private single-threaded fixed-size arena. Opaque handles are 1..=128.
// Zero is reserved only for compiler-managed moved/uninitialized slots;
// the native extraction routine never accepts zero.
const ARENA_RUNTIME: &str = r#"
.Larena_allocate:
  xor ecx, ecx
  lea rdx, [rip + .Larena_occupied]
.Larena_scan:
  cmp rcx, 128
  jae .Larena_exhausted
  cmp BYTE PTR [rdx + rcx], 0
  je .Larena_found
  cmp BYTE PTR [rdx + rcx], 1
  jne .Larena_invalid
  inc rcx
  jmp .Larena_scan
.Larena_found:
  lea rax, [rip + .Larena_data]
  mov QWORD PTR [rax + rcx*8], rdi
  mov BYTE PTR [rdx + rcx], 1
  lea rax, [rcx + 1]
  ret
.Larena_extract:
  test rdi, rdi
  jz .Larena_invalid
  cmp rdi, 128
  ja .Larena_invalid
  lea rcx, [rdi - 1]
  lea rdx, [rip + .Larena_occupied]
  cmp BYTE PTR [rdx + rcx], 1
  jne .Larena_invalid
  lea r8, [rip + .Larena_data]
  mov rax, QWORD PTR [r8 + rcx*8]
  mov QWORD PTR [r8 + rcx*8], 0
  mov BYTE PTR [rdx + rcx], 0
  ret
.Larena_invalid:
  mov edi, 71
  jmp .Lexit
.Larena_exhausted:
  mov edi, 72
  jmp .Lexit
"#;

// Private single-threaded owned heap. One trusted bootstrap mapping contains
// 4..64 fixed 1024-byte blocks. Header: generation, occupied payload words
// (zero means free). Payload is 64 qwords at +16. Remaining block bytes are
// never addressed. Handle: generation in bits 7..63, one-based slot in 0..6.
// A generation at the 57-bit cap is retired, never incremented or wrapped.
const HEAP_RUNTIME: &str = r#"
.Lheap_allocate:
  test rdi, rdi
  jz .Lheap_invalid
  cmp rsi, 1
  jb .Lheap_invalid
  cmp rsi, 64
  ja .Lheap_invalid
  mov r11, rdi
  mov r9, rsi
  mov r10, QWORD PTR [rip + .Lheap_base]
  xor ecx, ecx
.Lheap_scan:
  cmp rcx, .Lheap_block_count
  jae .Lheap_exhausted
  mov rax, QWORD PTR [r10 + 8]
  cmp rax, 64
  ja .Lheap_invalid
  mov r8, QWORD PTR [r10]
  mov rdx, 0x1ffffffffffffff
  cmp r8, rdx
  ja .Lheap_invalid
  test rax, rax
  jnz .Lheap_occupied
  cmp r8, rdx
  je .Lheap_next
  inc r8
  mov QWORD PTR [r10], r8
  mov QWORD PTR [r10 + 8], r9
  shl r8, 7
  inc rcx
  or r8, rcx
  cld
  lea rdi, [r10 + 16]
  xor eax, eax
  mov ecx, 64
  rep stosq
  lea rdi, [r10 + 16]
  mov rsi, r11
  mov rcx, r9
  rep movsq
  mov rax, r8
  ret
.Lheap_occupied:
  test r8, r8
  jz .Lheap_invalid
.Lheap_next:
  inc rcx
  add r10, 1024
  jmp .Lheap_scan
.Lheap_release:
  xor esi, esi
  xor edx, edx
.Lheap_consume:
  mov rcx, rdi
  and ecx, 127
  test rcx, rcx
  jz .Lheap_invalid
  cmp rcx, .Lheap_block_count
  ja .Lheap_invalid
  dec rcx
  shl rcx, 10
  add rcx, QWORD PTR [rip + .Lheap_base]
  mov r10, rcx
  mov r8, rdi
  shr r8, 7
  test r8, r8
  jz .Lheap_invalid
  cmp r8, QWORD PTR [r10]
  jne .Lheap_invalid
  mov r9, QWORD PTR [r10 + 8]
  cmp r9, 1
  jb .Lheap_invalid
  cmp r9, 64
  ja .Lheap_invalid
  test rsi, rsi
  jnz .Lheap_copy
  test rdx, rdx
  jne .Lheap_invalid
  jmp .Lheap_no_copy
.Lheap_copy:
  cmp rdx, r9
  jne .Lheap_invalid
  cld
  mov rdi, rsi
  lea rsi, [r10 + 16]
  mov rcx, r9
  rep movsq
.Lheap_no_copy:
  cld
  lea rdi, [r10 + 16]
  xor eax, eax
  mov ecx, 64
  rep stosq
  mov QWORD PTR [r10 + 8], 0
  ret
.Lheap_invalid:
  mov edi, 97
  jmp .Lexit
.Lheap_exhausted:
  mov edi, 98
  jmp .Lexit
"#;
