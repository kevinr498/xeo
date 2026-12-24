//! Experimental, deliberately closed Linux AArch64 console backend.
//! GNU AArch64 as/ld encode and link real native instructions. The frontend
//! must produce resolved typed IR; an additional target-specific whitelist
//! rejects every unsupported type, expression, effect and runtime profile.
//! No implicit fallback to x86, libc, dynamic linking or a broad sandbox.
use crate::{
    ast::{Bin, Unary},
    diag::{Diagnostic, Result},
    ir::{self, Expr, ExprKind as E, Stmt as S},
    types::{Integer, Primitive, Type},
};
use std::fmt::Write;

const ABI_ARGS: usize = 6; // preserve the existing language's scalar limit
const MAX_SLOTS: usize = 4096;
const AUDIT_ARCH_AARCH64: u32 = 0xc00000b7;
const SYS_WRITE: u32 = 64;
const SYS_EXIT: u32 = 93;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;

fn unsupported(message: impl Into<String>) -> Diagnostic {
    Diagnostic::new(
        "TARGET-002",
        format!(
            "linux-aarch64 experimental console subset: {}",
            message.into()
        ),
        0..0,
    )
}
fn require(ok: bool, why: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(unsupported(why))
    }
}
fn integer_ok(i: Integer) -> bool {
    matches!(i.bits, 8 | 16 | 32 | 64)
}
fn scalar(t: &Type) -> bool {
    match t {
        Type::Primitive(Primitive::Integer(i)) => integer_ok(*i),
        Type::Primitive(Primitive::Bool | Primitive::String) => true,
        _ => false,
    }
}

/// Target-specific gate. In addition to the frontend's own type checking,
/// check frame indices, type agreement and definite local availability for
/// admitted IR. Reject all unsupported constructs in ALL reachable or unused
/// functions; an uncalled unsupported function is not silently ignored.
pub fn validate(p: &ir::Program) -> Result<()> {
    require(
        p.listener.is_none(),
        "network and web profiles are unsupported",
    )?;
    require(
        p.proofs.is_empty(),
        "contracts and native proof evidence are unsupported",
    )?;
    let main = p
        .functions
        .get(p.main)
        .ok_or_else(|| unsupported("invalid entry ID"))?;
    require(
        main.args.is_empty() && main.result == Type::Unit,
        "entry must take no arguments and return Unit",
    )?;
    for f in &p.functions {
        require(
            f.throws.is_empty(),
            "recoverable effects and handlers are unsupported",
        )?;
        require(
            f.requires.is_none(),
            "native precondition gates are unsupported",
        )?;
        require(
            f.arena_slots.is_empty() && f.scratch == 0,
            "arena and aggregate scratch are unsupported",
        )?;
        require(
            f.args.len() <= ABI_ARGS && f.args.iter().all(scalar),
            "only up to six primitive arguments are supported",
        )?;
        require(
            f.result == Type::Unit || scalar(&f.result),
            "only primitive and Unit results are supported",
        )?;
        require(
            f.locals >= f.args.len() && f.locals <= MAX_SLOTS,
            "invalid scalar frame size",
        )?;
    }
    for f in &p.functions {
        let mut slots = vec![None; f.locals];
        for (slot, t) in slots.iter_mut().zip(&f.args) {
            *slot = Some(t.clone());
        }
        validate_stmts(p, f, &mut slots, &f.body)?;
    }
    Ok(())
}

fn validate_expr(p: &ir::Program, slots: &[Option<Type>], e: &Expr) -> Result<()> {
    require(
        scalar(&e.ty) || e.ty == Type::Unit,
        "unsupported expression representation",
    )?;
    match &e.kind {
        E::Int(n) => {
            let i = e.ty.integer().ok_or_else(|| unsupported("non-integer literal"))?;
            require(i.contains(if i.signed { *n as i64 as i128 } else { *n as i128 }), "noncanonical integer literal")
        }
        E::Bool(_) => require(e.ty == Type::BOOL, "invalid Bool literal"),
        E::String(_) => require(e.ty == Type::STRING, "invalid String literal"),
        E::Local(slot) => require(
            scalar(&e.ty) && slots.get(*slot).and_then(Option::as_ref) == Some(&e.ty),
            "unavailable or mistyped scalar local",
        ),
        E::Call(id, args) => {
            let f = p.functions.get(*id).ok_or_else(|| unsupported("invalid function ID"))?;
            require(args.len() == f.args.len() && e.ty == f.result, "invalid call ABI")?;
            for (arg, ty) in args.iter().zip(&f.args) {
                validate_expr(p, slots, arg)?;
                require(&arg.ty == ty, "invalid argument type")?;
            }
            Ok(())
        }
        E::Print(arg) => {
            validate_expr(p, slots, arg)?;
            require(p.stdout && scalar(&arg.ty) && e.ty == Type::Unit, "stdout not authorized or invalid print")
        }
        E::Convert { from, to, value } => {
            validate_expr(p, slots, value)?;
            require(integer_ok(*from) && integer_ok(*to)
                && value.ty.integer() == Some(*from) && e.ty.integer() == Some(*to),
                "invalid checked integer conversion")
        }
        E::Unary(op, arg) => {
            validate_expr(p, slots, arg)?;
            match op {
                Unary::Neg => require(arg.ty.integer().is_some_and(|i| i.signed) && e.ty == arg.ty, "invalid signed negation"),
                Unary::Not => require(arg.ty == Type::BOOL && e.ty == Type::BOOL, "invalid Bool negation"),
            }
        }
        E::Binary(op, a, b) => {
            validate_expr(p, slots, a)?;
            validate_expr(p, slots, b)?;
            require(a.ty == b.ty, "invalid binary operand types")?;
            match op {
                Bin::Add | Bin::Sub | Bin::Mul | Bin::Div | Bin::Rem =>
                    require(a.ty.integer().is_some() && e.ty == a.ty, "invalid integer arithmetic"),
                Bin::Eq | Bin::Ne =>
                    require((a.ty.integer().is_some() || a.ty == Type::BOOL) && e.ty == Type::BOOL, "invalid scalar equality"),
                Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge =>
                    require(a.ty.integer().is_some() && e.ty == Type::BOOL, "invalid integer comparison"),
                Bin::And | Bin::Or =>
                    require(a.ty == Type::BOOL && e.ty == Type::BOOL, "invalid short-circuit Bool operation"),
            }
        }
        // Explicit closed admission rather than depending on the x86 backend.
        // Newly introduced typed IR kinds remain rejected until implemented.
        _ => Err(unsupported("unsupported expression (aggregate, nominal, ownership, reference, arena or other expression)")),
    }
}

fn validate_stmts(
    p: &ir::Program,
    f: &ir::Function,
    slots: &mut [Option<Type>],
    body: &[ir::Stmt],
) -> Result<()> {
    for stmt in body {
        match stmt {
            S::Store(slot, e) => {
                validate_expr(p, slots, e)?;
                require(scalar(&e.ty), "only scalar locals are supported")?;
                let dst = slots
                    .get_mut(*slot)
                    .ok_or_else(|| unsupported("invalid frame slot"))?;
                require(
                    dst.as_ref().map_or(true, |t| t == &e.ty),
                    "scalar local storage type changed",
                )?;
                *dst = Some(e.ty.clone());
            }
            S::Expr(e) => validate_expr(p, slots, e)?,
            S::Return(e) => {
                if let Some(e) = e {
                    validate_expr(p, slots, e)?;
                    require(e.ty == f.result, "invalid return type")?;
                } else {
                    require(f.result == Type::Unit, "missing scalar return value")?;
                }
            }
            S::If(c, yes, no) => {
                validate_expr(p, slots, c)?;
                require(c.ty == Type::BOOL, "non-Bool condition")?;
                let mut a = slots.to_vec();
                let mut b = slots.to_vec();
                validate_stmts(p, f, &mut a, yes)?;
                validate_stmts(p, f, &mut b, no)?;
                for ((slot, a), b) in slots.iter_mut().zip(a).zip(b) {
                    // Only values initialized with the same type on both paths
                    // remain available afterwards. The frontend's unique slot
                    // allocation and lexical checks are still authoritative.
                    *slot = if a == b { a } else { None };
                }
            }
            S::While(c, block) => {
                validate_expr(p, slots, c)?;
                require(c.ty == Type::BOOL, "non-Bool loop condition")?;
                let mut loop_slots = slots.to_vec();
                validate_stmts(p, f, &mut loop_slots, block)?;
            }
            _ => {
                return Err(unsupported(
                    "unsupported statement (effects, aggregate match, ownership or references)",
                ))
            }
        }
    }
    Ok(())
}

type FilterInsn = (u16, u8, u8, u32);
/// Exact classic BPF: seccomp_data.arch at byte 4 then nr at byte 0.
/// Stdout requires BOTH dwords of 64-bit arg0 to be exactly fd 1.
/// Architecture mismatch, all other syscalls and noncanonical descriptors
/// kill the process, not return an ignorable errno.
fn console_filter(stdout: bool) -> Vec<FilterInsn> {
    let mut bpf = vec![
        (0x20, 0, 0, 4),
        (0x15, 1, 0, AUDIT_ARCH_AARCH64),
        (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
        (0x20, 0, 0, 0),
    ];
    if stdout {
        bpf.extend([
            (0x15, 8, 0, SYS_EXIT),
            (0x15, 1, 0, SYS_WRITE),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x20, 0, 0, 20),
            (0x15, 1, 0, 0),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x20, 0, 0, 16),
            (0x15, 1, 0, 1),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x06, 0, 0, SECCOMP_RET_ALLOW),
        ]);
    } else {
        bpf.extend([
            (0x15, 1, 0, SYS_EXIT),
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
            (0x06, 0, 0, SECCOMP_RET_ALLOW),
        ]);
    }
    bpf
}

/// Canonical little-endian filter bytes for host-side executable evidence.
pub fn expected_filter_bytes(stdout: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (code, jt, jf, k) in console_filter(stdout) {
        bytes.extend_from_slice(&code.to_le_bytes());
        bytes.extend_from_slice(&[jt, jf]);
        bytes.extend_from_slice(&k.to_le_bytes());
    }
    bytes
}

pub fn generate(p: &ir::Program) -> Result<String> {
    validate(p)?;
    let mut g = Generator {
        out: String::from(STARTUP),
        strings: Vec::new(),
        labels: 0,
        end: String::new(),
        depth: 0,
    };
    writeln!(g.out, "  bl .Lfn{}\n  mov x0, #0\n  b .Lexit", p.main).unwrap();
    g.out.push_str(FAILURES);
    for (id, f) in p.functions.iter().enumerate() {
        g.function(id, f);
    }
    if p.stdout {
        g.out.push_str(IO_RUNTIME);
    }
    g.out
        .push_str("\n.section .rodata\n.balign 8\n.Lseccomp_filter:\n");
    let bpf = console_filter(p.stdout);
    for (code, jt, jf, k) in &bpf {
        writeln!(g.out, "  .short {code}\n  .byte {jt}, {jf}\n  .long {k}").unwrap();
    }
    writeln!(
        g.out,
        ".balign 8\n.Lseccomp_program:\n  .short {}\n  .zero 6\n  .quad .Lseccomp_filter",
        bpf.len()
    )
    .unwrap();
    if p.stdout {
        g.out.push_str(".Lnewline:\n  .byte 10\n.Ltrue:\n  .byte 116, 114, 117, 101, 10\n.Lfalse:\n  .byte 102, 97, 108, 115, 101, 10\n");
    }
    for (i, s) in g.strings.iter().enumerate() {
        writeln!(g.out, ".balign 8\n.Lstr{i}:\n  .quad {}", s.len()).unwrap();
        for chunk in s.as_bytes().chunks(32) {
            let nums = chunk
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(g.out, "  .byte {nums}").unwrap();
        }
    }
    g.out.push_str(".section .note.GNU-stack,\"\",%progbits\n");
    Ok(g.out)
}

const STARTUP: &str = r#".arch armv8-a
.section .text
.global _start
.type _start, %function
_start:
  mov x9, sp
  tst x9, #15
  b.ne .Lstartup_fail
  // asm-generic syscall numbers for Linux AArch64, not x86.
  // prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).
  mov x0, #38
  mov x1, #1
  mov x2, xzr
  mov x3, xzr
  mov x4, xzr
  mov x8, #167
  svc #0
  cbnz x0, .Lstartup_fail
  // prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &sock_fprog, 0, 0).
  mov x0, #22
  mov x1, #2
  adrp x2, .Lseccomp_program
  add x2, x2, :lo12:.Lseccomp_program
  mov x3, xzr
  mov x4, xzr
  mov x8, #167
  svc #0
  cbnz x0, .Lstartup_fail
"#;
const FAILURES: &str = r#"
.Lstartup_fail:
  mov x0, #125
  b .Lexit
.Larithmetic_fail:
  mov x0, #70
  b .Lexit
.Lio_fail:
  mov x0, #74
.Lexit:
  mov x8, #93
  svc #0
  brk #0
"#;

struct Generator {
    out: String,
    strings: Vec<String>,
    labels: usize,
    end: String,
    depth: usize,
}
impl Generator {
    fn emit(&mut self, s: impl AsRef<str>) {
        writeln!(self.out, "  {}", s.as_ref()).unwrap();
    }
    fn mark(&mut self, label: &str) {
        writeln!(self.out, "{label}:").unwrap();
    }
    fn label(&mut self) -> String {
        let n = self.labels;
        self.labels += 1;
        format!(".Lbody{n}")
    }
    fn imm(&mut self, reg: &str, n: u64) {
        // Do not rely on pseudo-mov encoding a multi-instruction constant.
        self.emit(format!("movz {reg}, #{}", n & 0xffff));
        for shift in [16, 32, 48] {
            let part = (n >> shift) & 0xffff;
            if part != 0 {
                self.emit(format!("movk {reg}, #{part}, lsl #{shift}"));
            }
        }
    }
    fn address(&mut self, reg: &str, label: &str) {
        self.emit(format!("adrp {reg}, {label}"));
        self.emit(format!("add {reg}, {reg}, :lo12:{label}"));
    }
    fn slot_address(&mut self, slot: usize) {
        // x9 is a caller-clobbered scratch (never a live argument/return).
        self.imm("x9", (8 * (slot + 1)) as u64);
        self.emit("sub x9, x29, x9");
    }
    fn push(&mut self) {
        // 16-byte stack cells preserve AAPCS64 alignment at every call.
        self.emit("str x0, [sp, #-16]!");
        self.depth += 1;
    }
    fn pop(&mut self, reg: &str) {
        self.emit(format!("ldr {reg}, [sp], #16"));
        self.depth -= 1;
    }
    fn function(&mut self, id: usize, f: &ir::Function) {
        self.depth = 0;
        self.end = self.label();
        self.mark(&format!(".Lfn{id}"));
        self.emit("stp x29, x30, [sp, #-16]!");
        self.emit("mov x29, sp");
        let frame = (8 * f.locals + 15) & !15;
        if frame != 0 {
            self.imm("x9", frame as u64);
            self.emit("sub sp, sp, x9");
        }
        for slot in 0..f.args.len() {
            self.slot_address(slot);
            self.emit(format!("str x{slot}, [x9]"));
        }
        self.stmts(&f.body);
        if f.result == Type::Unit {
            self.emit("mov x0, xzr");
        } else {
            // Valid typed frontend IR has a guaranteed scalar return.
            self.emit("brk #0");
        }
        self.mark(&self.end.clone());
        self.emit("mov sp, x29");
        self.emit("ldp x29, x30, [sp], #16");
        self.emit("ret");
        assert_eq!(self.depth, 0, "unbalanced internal expression stack");
    }
    fn stmts(&mut self, body: &[ir::Stmt]) {
        for stmt in body {
            match stmt {
                S::Store(slot, e) => {
                    self.expr(e);
                    self.slot_address(*slot);
                    self.emit("str x0, [x9]");
                }
                S::Expr(e) => self.expr(e),
                S::Return(e) => {
                    if let Some(e) = e {
                        self.expr(e);
                    } else {
                        self.emit("mov x0, xzr");
                    }
                    self.emit(format!("b {}", self.end));
                }
                S::If(c, a, b) => {
                    let other = self.label();
                    let end = self.label();
                    self.expr(c);
                    self.emit(format!("cbz x0, {other}"));
                    self.stmts(a);
                    self.emit(format!("b {end}"));
                    self.mark(&other);
                    self.stmts(b);
                    self.mark(&end);
                }
                S::While(c, body) => {
                    let start = self.label();
                    let end = self.label();
                    self.mark(&start);
                    self.expr(c);
                    self.emit(format!("cbz x0, {end}"));
                    self.stmts(body);
                    self.emit(format!("b {start}"));
                    self.mark(&end);
                }
                _ => unreachable!("closed ARM64 target whitelist validated statements"),
            }
            assert_eq!(self.depth, 0, "statement left expression stack values");
        }
    }
    fn range(&mut self, i: Integer) {
        if i.bits == 64 {
            return;
        }
        if i.signed {
            self.imm("x2", i.min() as u64);
            self.emit("cmp x0, x2");
            self.emit("b.lt .Larithmetic_fail");
            self.imm("x2", i.max() as u64);
            self.emit("cmp x0, x2");
            self.emit("b.gt .Larithmetic_fail");
        } else {
            self.imm("x2", i.max() as u64);
            self.emit("cmp x0, x2");
            self.emit("b.hi .Larithmetic_fail");
        }
    }
    fn convert(&mut self, from: Integer, to: Integer) {
        match (from.signed, to.signed) {
            (true, true) | (false, false) => {
                if to.bits < from.bits {
                    self.range(to);
                }
            }
            (true, false) => {
                self.emit("cmp x0, #0");
                self.emit("b.lt .Larithmetic_fail");
                self.range(to);
            }
            (false, true) => {
                self.imm("x2", to.max() as u64);
                self.emit("cmp x0, x2");
                self.emit("b.hi .Larithmetic_fail");
            }
        }
    }
    fn expr(&mut self, e: &ir::Expr) {
        match &e.kind {
            E::Int(n) => self.imm("x0", *n),
            E::Bool(v) => self.emit(if *v { "mov x0, #1" } else { "mov x0, xzr" }),
            E::String(s) => {
                let i = if let Some(i) = self.strings.iter().position(|t| t == s) {
                    i
                } else {
                    let i = self.strings.len();
                    self.strings.push(s.clone());
                    i
                };
                self.address("x0", &format!(".Lstr{i}"));
            }
            E::Local(slot) => {
                self.slot_address(*slot);
                self.emit("ldr x0, [x9]");
            }
            E::Call(id, args) => {
                for a in args {
                    self.expr(a);
                    self.push();
                }
                for n in (0..args.len()).rev() {
                    self.pop(&format!("x{n}"));
                }
                self.emit(format!("bl .Lfn{id}"));
            }
            E::Print(arg) => {
                self.expr(arg);
                let routine = match &arg.ty {
                    Type::Primitive(Primitive::Integer(i)) if i.signed => ".Lprint_int",
                    Type::Primitive(Primitive::Integer(_)) => ".Lprint_uint",
                    Type::Primitive(Primitive::Bool) => ".Lprint_bool",
                    Type::Primitive(Primitive::String) => ".Lprint_string",
                    _ => unreachable!("validated print type"),
                };
                self.emit(format!("bl {routine}"));
                self.emit("mov x0, xzr");
            }
            E::Convert { from, to, value } => {
                self.expr(value);
                self.convert(*from, *to);
            }
            E::Unary(op, v) => {
                self.expr(v);
                match op {
                    Unary::Neg => {
                        self.emit("negs x0, x0");
                        self.emit("b.vs .Larithmetic_fail");
                        self.range(v.ty.integer().unwrap());
                    }
                    Unary::Not => self.emit("eor x0, x0, #1"),
                }
            }
            E::Binary(Bin::And, a, b) => {
                let end = self.label();
                self.expr(a);
                self.emit(format!("cbz x0, {end}"));
                self.expr(b);
                self.mark(&end);
            }
            E::Binary(Bin::Or, a, b) => {
                let end = self.label();
                self.expr(a);
                self.emit(format!("cbnz x0, {end}"));
                self.expr(b);
                self.mark(&end);
            }
            E::Binary(op, a, b) => {
                self.expr(a);
                self.push();
                self.expr(b);
                self.pop("x1"); // lhs=x1, rhs=x0
                let i = a.ty.integer();
                match op {
                    Bin::Add | Bin::Sub | Bin::Mul => {
                        let i = i.unwrap();
                        match op {
                            Bin::Add => {
                                self.emit("adds x0, x1, x0");
                                self.emit(if i.signed {
                                    "b.vs .Larithmetic_fail"
                                } else {
                                    "b.cs .Larithmetic_fail"
                                });
                            }
                            Bin::Sub => {
                                self.emit("subs x0, x1, x0");
                                self.emit(if i.signed {
                                    "b.vs .Larithmetic_fail"
                                } else {
                                    "b.cc .Larithmetic_fail"
                                });
                            }
                            Bin::Mul => {
                                // Full 128-bit multiplication, compare high
                                // limb to sign-extension (signed) or zero.
                                self.emit("mul x2, x1, x0");
                                if i.signed {
                                    self.emit("smulh x3, x1, x0");
                                    self.emit("asr x4, x2, #63");
                                    self.emit("cmp x3, x4");
                                    self.emit("b.ne .Larithmetic_fail");
                                } else {
                                    self.emit("umulh x3, x1, x0");
                                    self.emit("cbnz x3, .Larithmetic_fail");
                                }
                                self.emit("mov x0, x2");
                            }
                            _ => unreachable!(),
                        }
                        self.range(i);
                    }
                    Bin::Div | Bin::Rem => {
                        let i = i.unwrap();
                        // AArch64 division does NOT trap zero or MIN/-1.
                        // Explicitly trap both, including remainder.
                        self.emit("cbz x0, .Larithmetic_fail");
                        if i.signed {
                            let safe = self.label();
                            self.emit("cmn x0, #1");
                            self.emit(format!("b.ne {safe}"));
                            self.imm("x2", i.min() as u64);
                            self.emit("cmp x1, x2");
                            self.emit("b.eq .Larithmetic_fail");
                            self.mark(&safe);
                            self.emit("sdiv x2, x1, x0");
                        } else {
                            self.emit("udiv x2, x1, x0");
                        }
                        if *op == Bin::Rem {
                            self.emit("msub x0, x2, x0, x1");
                        } else {
                            self.emit("mov x0, x2");
                        }
                        self.range(i);
                    }
                    Bin::Eq | Bin::Ne | Bin::Lt | Bin::Le | Bin::Gt | Bin::Ge => {
                        let signed = i.map(|t| t.signed).unwrap_or(true);
                        let cond = match op {
                            Bin::Eq => "eq",
                            Bin::Ne => "ne",
                            Bin::Lt => {
                                if signed {
                                    "lt"
                                } else {
                                    "lo"
                                }
                            }
                            Bin::Le => {
                                if signed {
                                    "le"
                                } else {
                                    "ls"
                                }
                            }
                            Bin::Gt => {
                                if signed {
                                    "gt"
                                } else {
                                    "hi"
                                }
                            }
                            Bin::Ge => {
                                if signed {
                                    "ge"
                                } else {
                                    "hs"
                                }
                            }
                            _ => unreachable!(),
                        };
                        self.emit("cmp x1, x0");
                        self.emit(format!("cset x0, {cond}"));
                    }
                    Bin::And | Bin::Or => unreachable!(),
                }
            }
            _ => unreachable!("closed ARM64 whitelist validated expressions"),
        }
    }
}

// Linux AArch64 syscall ABI: x8 syscall, x0..x5 arguments, x0 result.
// Only this routine calls write, always on literal fd 1. AArch64 LE
// immutable strings are [u64 length][UTF-8 bytes], like the x86 representation.
const IO_RUNTIME: &str = r#"
.Lwrite_stdout:
  cbz x2, .Lwrite_done
.Lwrite_again:
  mov x0, #1
  mov x8, #64
  svc #0
  cmn x0, #4
  b.eq .Lwrite_again
  cmp x0, #0
  b.le .Lio_fail
  cmp x0, x2
  b.hi .Lio_fail
  add x1, x1, x0
  sub x2, x2, x0
  cbnz x2, .Lwrite_again
.Lwrite_done:
  ret

.Lprint_string:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  ldr x2, [x0]
  add x1, x0, #8
  bl .Lwrite_stdout
  adrp x1, .Lnewline
  add x1, x1, :lo12:.Lnewline
  mov x2, #1
  bl .Lwrite_stdout
  ldp x29, x30, [sp], #16
  ret

.Lprint_bool:
  cbz x0, .Lprint_false
  adrp x1, .Ltrue
  add x1, x1, :lo12:.Ltrue
  mov x2, #5
  b .Lwrite_stdout
.Lprint_false:
  adrp x1, .Lfalse
  add x1, x1, :lo12:.Lfalse
  mov x2, #6
  b .Lwrite_stdout

.Lprint_int:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  sub sp, sp, #32
  mov x3, x0
  mov x4, xzr
  cmp x3, #0
  b.ge .Lprint_digits
  mov x4, #1
  // MIN magnitude wraps to 2^63 as an unsigned value; intentional.
  neg x3, x3
  b .Lprint_digits

.Lprint_uint:
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  sub sp, sp, #32
  mov x3, x0
  mov x4, xzr

.Lprint_digits:
  add x1, sp, #31
  mov w5, #10
  strb w5, [x1]
  mov x6, #10
.Ldigit:
  udiv x7, x3, x6
  msub x5, x7, x6, x3
  add w5, w5, #48
  strb w5, [x1, #-1]!
  mov x3, x7
  cbnz x3, .Ldigit
  cbz x4, .Ldigits_done
  mov w5, #45
  strb w5, [x1, #-1]!
.Ldigits_done:
  add x2, sp, #32
  sub x2, x2, x1
  bl .Lwrite_stdout
  mov sp, x29
  ldp x29, x30, [sp], #16
  ret
"#;

#[cfg(test)]
mod tests {
    use super::*;

    // Independent interpreter for exactly the classic BPF instruction subset
    // we emit. This checks branch arithmetic, not actual kernel behavior.
    fn evaluate(bpf: &[FilterInsn], arch: u32, nr: u32, fd: u64) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        loop {
            let (op, yes, no, k) = bpf[pc];
            match op {
                0x20 => {
                    acc = match k {
                        0 => nr,
                        4 => arch,
                        16 => fd as u32,
                        20 => (fd >> 32) as u32,
                        _ => panic!("unexpected offset"),
                    };
                    pc += 1;
                }
                0x15 => pc += 1 + if acc == k { yes } else { no } as usize,
                0x06 => return k,
                _ => panic!("unexpected BPF instruction"),
            }
        }
    }
    #[test]
    fn arm_filter_exact_arch_syscall_and_full_fd() {
        for stdout in [false, true] {
            let bpf = console_filter(stdout);
            for arch in [AUDIT_ARCH_AARCH64, 0xc000003e, 0x40000028, 0x800000b7, 0] {
                for nr in 0..=1024 {
                    for fd in [0, 1, 2, 3, u64::MAX, 0x1_0000_0001] {
                        let allowed = arch == AUDIT_ARCH_AARCH64
                            && (nr == SYS_EXIT || stdout && nr == SYS_WRITE && fd == 1);
                        assert_eq!(
                            evaluate(&bpf, arch, nr, fd),
                            if allowed {
                                SECCOMP_RET_ALLOW
                            } else {
                                SECCOMP_RET_KILL_PROCESS
                            }
                        );
                    }
                }
            }
            assert_eq!(
                evaluate(&bpf, AUDIT_ARCH_AARCH64, 0x4000_0040, 1),
                SECCOMP_RET_KILL_PROCESS
            );
        }
    }
}
