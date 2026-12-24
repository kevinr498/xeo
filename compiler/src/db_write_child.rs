//! Independent fixed-frame native transaction child. The host broker owns all
//! database authority; generated machine code receives only a checked outcome.
use std::fmt::Write;
pub const REQUEST_BYTES: usize = 40;
pub const RESPONSE_BYTES: usize = 48;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Outcome {
    Committed = 0,
    NoDispatch = 1,
    BeginFailed = 2,
    FirstRolledBack = 3,
    SecondRolledBack = 4,
    RollbackUnconfirmed = 5,
    CommitUnknown = 6,
}
impl Outcome {
    pub fn exit_code(self) -> i32 {
        if self == Self::Committed {
            0
        } else {
            82 + self as i32
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            Self::Committed => "confirmed committed",
            Self::NoDispatch => "no INSERT dispatched",
            Self::BeginFailed => "begin failed before mutation",
            Self::FirstRolledBack => "first INSERT failed; rollback confirmed",
            Self::SecondRolledBack => "second INSERT failed; rollback confirmed",
            Self::RollbackUnconfirmed => "rollback unconfirmed; connection discarded",
            Self::CommitUnknown => "commit outcome unknown; connection discarded",
        }
    }
}
pub fn request(plan: &[u8; 32]) -> [u8; REQUEST_BYTES] {
    let mut out = [0; REQUEST_BYTES];
    out[..8].copy_from_slice(b"XEOQ0003");
    out[8..].copy_from_slice(plan);
    out
}
pub fn response(plan: &[u8; 32], outcome: Outcome) -> [u8; RESPONSE_BYTES] {
    let mut out = [0; RESPONSE_BYTES];
    out[..8].copy_from_slice(b"XEOR0003");
    out[8..40].copy_from_slice(plan);
    out[40..].copy_from_slice(&(outcome as u64).to_le_bytes());
    out
}
pub fn generate(_app: &crate::db::WriteApplication, plan: &[u8; 32]) -> String {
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
  mov edx,48
  syscall
  cmp rax,48
  jne .Lprotocol_fail
  cld
  lea rsi,[rip+.Lresponse]
  lea rdi,[rip+.Lreply_prefix]
  mov ecx,5
  repe cmpsq
  jne .Lprotocol_fail
  mov r12,[rip+.Lresponse+40]
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,48
  syscall
  test rax,rax
  jne .Lprotocol_fail
  cmp r12,6
  ja .Lprotocol_fail
  xor edi,edi
  test r12,r12
  jz .Lexit
  lea edi,[r12+82]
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
    bytes(&mut s, &response(plan, Outcome::Committed)[..40]);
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
    allow(&mut s, &mut n, 0, &["0", ".Lresponse", "48"]);
    allow(&mut s, &mut n, 7, &[".Lpollfd", "1", "30000"]);
    allow(&mut s, &mut n, 60, &[]);
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    writeln!(s,".balign 8\n.Lfilter_program:\n  .short {n}\n  .zero 6\n  .quad .Lfilter\n.section .data\n.balign 8\n.Lpollfd: .long 0\n.short 1,0\n.section .bss\n.balign 8\n.Lresponse: .zero 48\n.Lstat: .zero 144\n.section .note.GNU-stack,\"\",@progbits").unwrap();
    s
}
