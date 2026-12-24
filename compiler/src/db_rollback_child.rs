//! Independent fixed-frame native rollback-handler child. The host broker owns all
//! database authority; generated machine code receives only a checked outcome.
use std::fmt::Write;
pub const REQUEST_BYTES: usize = 40;
pub const RESPONSE_BYTES: usize = 56;
use crate::db_write_child::Outcome;
/// Exact synthetic DbWriteReason tag ABI, independent of Rust WriteReason order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Reason {
    Unique = 0,
    ForeignKey = 1,
    Check = 2,
    NotNull = 3,
    PermissionDenied = 4,
    Other = 5,
    AffectedRows = 6,
}
impl Reason {
    pub fn name(self) -> &'static str {
        crate::db::DB_WRITE_REASONS[self as usize]
    }
}
pub fn request(plan: &[u8; 32]) -> [u8; REQUEST_BYTES] {
    let mut out = [0; REQUEST_BYTES];
    out[..8].copy_from_slice(b"XEOQ0004");
    out[8..].copy_from_slice(plan);
    out
}
pub fn response(plan: &[u8; 32], outcome: Outcome, reason: Option<Reason>) -> [u8; RESPONSE_BYTES] {
    let mut out = [0; RESPONSE_BYTES];
    out[..8].copy_from_slice(b"XEOR0004");
    out[8..40].copy_from_slice(plan);
    let rolled = matches!(
        outcome,
        Outcome::FirstRolledBack | Outcome::SecondRolledBack
    );
    assert_eq!(
        rolled,
        reason.is_some(),
        "reason is required exactly for confirmed rollback"
    );
    out[40..48].copy_from_slice(&(outcome as u64).to_le_bytes());
    out[48..].copy_from_slice(&reason.map(|r| r as u64).unwrap_or(0).to_le_bytes());
    out
}
pub fn generate(app: &crate::db::WriteApplication, plan: &[u8; 32]) -> String {
    let mut s = String::from(
        r#".intel_syntax noprefix
.section .text
.global _start
.type _start,@function
_start:
  and rsp,-16
  xor edi,edi
  xor r14d,r14d
  call .Lcheck_pipe
  mov edi,1
  mov r14d,1
  call .Lcheck_pipe
  mov eax,436
  mov edi,2
  mov esi,-1
  xor edx,edx
  syscall
  test rax,rax
  jne .Lstartup_fail
  mov eax,157
  mov edi,38
  mov esi,1
  xor edx,edx
  xor r10d,r10d
  xor r8d,r8d
  xor r9d,r9d
  syscall
  test rax,rax
  jne .Lstartup_fail
"#,
    );
    s.push_str(crate::x86_startup::PERSONALITY_GUARD);
    s.push_str(
        r#"  mov eax,157
  mov edi,22
  mov esi,2
  lea rdx,[rip+.Lfilter_program]
  xor r10d,r10d
  xor r8d,r8d
  xor r9d,r9d
  syscall
  test rax,rax
  jne .Lstartup_fail
.Lsandboxed:
  mov eax,1
  mov edi,1
  lea rsi,[rip+.Lrequest]
  mov edx,40
  syscall
  cmp rax,40
  jne .Lprotocol_fail
  mov eax,3
  mov edi,1
  syscall
  test rax,rax
  jne .Lprotocol_fail
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,56
  syscall
  cmp rax,56
  jne .Lprotocol_fail
  cld
  lea rsi,[rip+.Lresponse]
  lea rdi,[rip+.Lreply_prefix]
  mov ecx,5
  repe cmpsq
  jne .Lprotocol_fail
  mov r12,[rip+.Lresponse+40]
  mov r13,[rip+.Lresponse+48]
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,56
  syscall
  test rax,rax
  jne .Lprotocol_fail
  cmp r12,6
  ja .Lprotocol_fail
  cmp r12,3
  je .Lrollback_handler
  cmp r12,4
  je .Lrollback_handler
  test r13,r13
  jne .Lprotocol_fail
  jmp .Loriginal_status
.Lrollback_handler:
  cmp r13,6
  ja .Lprotocol_fail
  # Exact nested aggregate layout: DbRollback stage tag + DbWriteReason
  # unit-enum tag. Save actual wire outcome independently of handler registers.
  sub rsp,32
  lea rax,[r12-3]
  mov [rsp],rax
  mov [rsp+8],r13
  mov [rsp+16],r12
  mov rdi,rsp
  call .Lfn0
  mov r12,[rsp+16]
  add rsp,32
  cmp rax,1
  je .Lhandled
  test rax,rax
  jne .Lprotocol_fail
.Loriginal_status:
  xor edi,edi
  test r12,r12
  jz .Lexit
  lea edi,[r12+82]
  jmp .Lexit
.Lhandled:
  mov edi,90
  jmp .Lexit
.Larithmetic_fail:
  mov edi,70
  jmp .Lexit
.Lwait_response:
  mov WORD PTR [rip+.Lpollfd+6],0
  mov eax,7
  lea rdi,[rip+.Lpollfd]
  mov esi,1
  mov edx,30000
  syscall
  cmp rax,1
  jne .Lprotocol_fail
  test WORD PTR [rip+.Lpollfd+6],0x11
  jz .Lprotocol_fail
  ret
.Lcheck_pipe:
  mov eax,72
  mov esi,3
  xor edx,edx
  syscall
  test rax,rax
  js .Lstartup_fail
  and eax,0x803
  cmp eax,r14d
  jne .Lstartup_fail
  mov eax,5
  lea rsi,[rip+.Lstat]
  syscall
  test rax,rax
  jne .Lstartup_fail
  mov eax,DWORD PTR [rip+.Lstat+24]
  and eax,0xf000
  cmp eax,0x1000
  jne .Lstartup_fail
  ret
.Lprotocol_fail:
  mov edi,81
  jmp .Lexit
.Lstartup_fail:
  mov edi,125
.Lexit:
  mov eax,60
  syscall
  ud2
.section .rodata
.balign 8
.Lrequest:
"#,
    );
    fn bytes(s: &mut String, b: &[u8]) {
        writeln!(
            s,
            "  .byte {}",
            b.iter().map(u8::to_string).collect::<Vec<_>>().join(", ")
        )
        .unwrap();
    }
    bytes(&mut s, &request(plan));
    s.push_str(".balign 8\n.Lreply_prefix:\n");
    bytes(&mut s, &response(plan, Outcome::Committed, None)[..40]);
    s.push_str(".balign 8\n.Lfilter:\n");
    let mut n = 0;
    fn emit(s: &mut String, n: &mut usize, code: u16, jt: u8, jf: u8, k: &str) {
        writeln!(s, "  .short {code}\n  .byte {jt},{jf}\n  .long {k}").unwrap();
        *n += 1;
    }
    fn allow(s: &mut String, n: &mut usize, nr: u32, args: &[&str]) {
        emit(s, n, 0x15, 0, (args.len() * 6 + 1) as u8, &nr.to_string());
        for (a, v) in args.iter().enumerate() {
            let off = 16 + 8 * a;
            emit(s, n, 0x20, 0, 0, &(off + 4).to_string());
            emit(s, n, 0x15, 1, 0, "0");
            emit(s, n, 6, 0, 0, "0x80000000");
            emit(s, n, 0x20, 0, 0, &off.to_string());
            emit(s, n, 0x15, 1, 0, v);
            emit(s, n, 6, 0, 0, "0x80000000");
        }
        emit(s, n, 6, 0, 0, "0x7fff0000");
    }
    emit(&mut s, &mut n, 0x20, 0, 0, "4");
    emit(&mut s, &mut n, 0x15, 1, 0, "0xc000003e");
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    emit(&mut s, &mut n, 0x20, 0, 0, "0");
    allow(&mut s, &mut n, 1, &["1", ".Lrequest", "40"]);
    allow(&mut s, &mut n, 3, &["1"]);
    allow(&mut s, &mut n, 0, &["0", ".Lresponse", "56"]);
    allow(&mut s, &mut n, 7, &[".Lpollfd", "1", "30000"]);
    allow(&mut s, &mut n, 60, &[]);
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    writeln!(s,".balign 8\n.Lfilter_program:\n  .short {n}\n  .zero 6\n  .quad .Lfilter\n.section .data\n.balign 8\n.Lpollfd: .long 0\n.short 1,0\n.section .bss\n.balign 8\n.Lresponse: .zero 56\n.Lstat: .zero 144\n.section .note.GNU-stack,\"\",@progbits").unwrap();
    s.push_str(&crate::codegen::db_handler_fragment(
        app.rollback_handler().expect("checked rollback handler"),
    ));
    s
}
