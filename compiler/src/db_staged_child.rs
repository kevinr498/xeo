//! Native ordered staged transaction child. All five requests are immutable
//! frames bound to one approved plan. The host owns the actual transaction.
use crate::db_rollback_child::Reason;
use std::fmt::Write;
pub const REQUEST_BYTES: usize = 48;
pub const RESPONSE_BYTES: usize = 64;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Phase {
    Begin = 0,
    First = 1,
    Second = 2,
    Commit = 3,
    Rollback = 4,
}
impl Phase {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Commit | Self::Rollback)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Status {
    Committed = 0,
    NoDispatch = 1,
    BeginFailed = 2,
    FirstRolledBack = 3,
    SecondRolledBack = 4,
    RollbackUnconfirmed = 5,
    CommitUnknown = 6,
    Ack = 7,
    CommitRefused = 8,
    RollbackResolved = 9,
    SecondBypass = 10,
}
impl Status {
    pub fn needs_reason(self) -> bool {
        matches!(
            self,
            Self::FirstRolledBack
                | Self::SecondRolledBack
                | Self::CommitRefused
                | Self::RollbackResolved
        )
    }
    pub fn exit_code(self) -> Option<i32> {
        Some(match self {
            Self::Committed => 0,
            Self::NoDispatch => 83,
            Self::BeginFailed => 84,
            Self::FirstRolledBack => 85,
            Self::SecondRolledBack | Self::RollbackResolved | Self::SecondBypass => 86,
            Self::RollbackUnconfirmed => 87,
            Self::CommitUnknown => 88,
            Self::CommitRefused => 90,
            Self::Ack => return None,
        })
    }
    pub fn description(self) -> &'static str {
        match self {
            Self::Committed => "confirmed committed",
            Self::NoDispatch => "no INSERT dispatched",
            Self::BeginFailed => "begin failed before mutation",
            Self::FirstRolledBack => "first INSERT failed; rollback confirmed",
            Self::SecondRolledBack | Self::RollbackResolved => {
                "second INSERT failed; rollback confirmed"
            }
            Self::SecondBypass => "scope failed before COMMIT; rollback confirmed",
            Self::RollbackUnconfirmed => "rollback unconfirmed; connection discarded",
            Self::CommitUnknown => "commit outcome unknown; connection discarded",
            Self::CommitRefused => {
                "second INSERT failed; rollback confirmed; poisoned scope commit refused"
            }
            Self::Ack => "stage acknowledged; not committed",
        }
    }
}
pub fn request(plan: &[u8; 32], phase: Phase) -> [u8; REQUEST_BYTES] {
    let mut out = [0; REQUEST_BYTES];
    out[..8].copy_from_slice(b"XEOQ0005");
    out[8..40].copy_from_slice(plan);
    out[40..].copy_from_slice(&(phase as u64).to_le_bytes());
    out
}
pub fn response(
    plan: &[u8; 32],
    phase: Phase,
    status: Status,
    reason: Option<Reason>,
) -> [u8; RESPONSE_BYTES] {
    assert_eq!(status.needs_reason(), reason.is_some());
    let mut out = [0; RESPONSE_BYTES];
    out[..8].copy_from_slice(b"XEOR0005");
    out[8..40].copy_from_slice(plan);
    out[40..48].copy_from_slice(&(phase as u64).to_le_bytes());
    out[48..56].copy_from_slice(&(status as u64).to_le_bytes());
    out[56..].copy_from_slice(&reason.map(|r| r as u64).unwrap_or(0).to_le_bytes());
    out
}
pub fn parse_request(plan: &[u8; 32], frame: &[u8]) -> Option<Phase> {
    [
        Phase::Begin,
        Phase::First,
        Phase::Second,
        Phase::Commit,
        Phase::Rollback,
    ]
    .into_iter()
    .find(|p| frame == request(plan, *p))
}
pub fn generate(app: &crate::db::WriteApplication, plan: &[u8; 32]) -> String {
    assert!(app.staged());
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
  xor r12d,r12d
  call .Lexchange
  test r14,r14
  jne .Lprotocol_fail
  cmp r13,7
  je .Lfirst
  cmp r13,1
  je .Lterminal_failure
  cmp r13,2
  je .Lterminal_failure
  cmp r13,5
  je .Lterminal_failure
  jmp .Lprotocol_fail
.Lfirst:
  mov r12d,1
  call .Lexchange
  cmp r13,3
  je .Lfirst_failed
  test r14,r14
  jne .Lprotocol_fail
  cmp r13,7
  je .Lsecond
  cmp r13,5
  je .Lterminal_failure
  jmp .Lprotocol_fail
.Lfirst_failed:
  cmp r14,6
  ja .Lprotocol_fail
  jmp .Lterminal_failure
.Lsecond:
  mov r12d,2
  call .Lexchange
  cmp r13,4
  je .Lcatch
  test r14,r14
  jne .Lprotocol_fail
  cmp r13,7
  je .Lhealthy_commit
  cmp r13,5
  je .Lterminal_failure
  cmp r13,10
  je .Lterminal_failure
  jmp .Lprotocol_fail
.Lhealthy_commit:
  mov r12d,3
  call .Lexchange
  test r14,r14
  jne .Lprotocol_fail
  cmp r13,0
  je .Lterminal_status
  cmp r13,5
  je .Lterminal_status
  cmp r13,6
  je .Lterminal_status
  cmp r13,10
  je .Lterminal_status
  jmp .Lprotocol_fail
.Lcatch:
  cmp r14,6
  ja .Lprotocol_fail
  # Synthetic DbRollback.Second and the validated DbWriteReason payload.
  sub rsp,32
  mov QWORD PTR [rsp],1
  mov [rsp+8],r14
  mov [rsp+16],r14
  mov rdi,rsp
  call .Lfn0
  mov rbx,[rsp+16]
  add rsp,32
  cmp rax,1
  je .Lhandled
  test rax,rax
  jne .Lprotocol_fail
  mov r12d,4
  call .Lexchange
  cmp r13,9
  jne .Lprotocol_fail
  cmp r14,rbx
  jne .Lprotocol_fail
  jmp .Lterminal_status
.Lhandled:
  # Even an accepted catch reaches scope commit; the broker must consume
  # the poisoned transaction and prove that commit was refused without SQL.
  mov r12d,3
  call .Lexchange
  cmp r13,8
  jne .Lprotocol_fail
  cmp r14,rbx
  jne .Lprotocol_fail
  jmp .Lterminal_status
.Lterminal_failure:
  call .Lclose_request
.Lterminal_status:
  call .Lreply_eof
  xor edi,edi
  cmp r13,0
  je .Lexit
  cmp r13,8
  je .Lexit_handled
  cmp r13,9
  je .Lexit_second
  cmp r13,10
  je .Lexit_second
  lea edi,[r13+82]
  jmp .Lexit
.Lexit_handled:
  mov edi,90
  jmp .Lexit
.Lexit_second:
  mov edi,86
  jmp .Lexit
.Larithmetic_fail:
  mov edi,70
  jmp .Lexit
.Lexchange:
  cmp r12,4
  ja .Lprotocol_fail
  imul rax,r12,48
  lea rsi,[rip+.Lrequest0]
  add rsi,rax
  mov eax,1
  mov edi,1
  mov edx,48
  syscall
  cmp rax,48
  jne .Lprotocol_fail
  cmp r12,3
  jb .Lawait_reply
  call .Lclose_request
.Lawait_reply:
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,64
  syscall
  cmp rax,64
  jne .Lprotocol_fail
  cld
  lea rsi,[rip+.Lresponse]
  lea rdi,[rip+.Lreply_prefix]
  mov ecx,5
  repe cmpsq
  jne .Lprotocol_fail
  cmp [rip+.Lresponse+40],r12
  jne .Lprotocol_fail
  mov r13,[rip+.Lresponse+48]
  mov r14,[rip+.Lresponse+56]
  ret
.Lclose_request:
  mov eax,3
  mov edi,1
  syscall
  test rax,rax
  jne .Lprotocol_fail
  ret
.Lreply_eof:
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,64
  syscall
  test rax,rax
  jne .Lprotocol_fail
  ret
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
    for p in [
        Phase::Begin,
        Phase::First,
        Phase::Second,
        Phase::Commit,
        Phase::Rollback,
    ] {
        writeln!(s, ".Lrequest{}:", p as u64).unwrap();
        bytes(&mut s, &request(plan, p));
    }
    s.push_str(".balign 8\n.Lreply_prefix:\n");
    bytes(
        &mut s,
        &response(plan, Phase::Begin, Status::Ack, None)[..40],
    );
    s.push_str(".balign 8\n.Lfilter:\n");
    let mut n = 0;
    fn emit(s: &mut String, n: &mut usize, code: u16, jt: u8, jf: u8, k: &str) {
        writeln!(s, "  .short {code}\n  .byte {jt},{jf}\n  .long {k}").unwrap();
        *n += 1;
    }
    fn exact(s: &mut String, n: &mut usize, arg: usize, v: &str) {
        let off = 16 + 8 * arg;
        emit(s, n, 0x20, 0, 0, &(off + 4).to_string());
        emit(s, n, 0x15, 1, 0, "0");
        emit(s, n, 6, 0, 0, "0x80000000");
        emit(s, n, 0x20, 0, 0, &off.to_string());
        emit(s, n, 0x15, 1, 0, v);
        emit(s, n, 6, 0, 0, "0x80000000");
    }
    fn allow(s: &mut String, n: &mut usize, nr: u32, args: &[&str]) {
        emit(s, n, 0x15, 0, (args.len() * 6 + 1) as u8, &nr.to_string());
        for (a, v) in args.iter().enumerate() {
            exact(s, n, a, v);
        }
        emit(s, n, 6, 0, 0, "0x7fff0000");
    }
    emit(&mut s, &mut n, 0x20, 0, 0, "4");
    emit(&mut s, &mut n, 0x15, 1, 0, "0xc000003e");
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    emit(&mut s, &mut n, 0x20, 0, 0, "0");
    // Write requires exact fd/count and one of five immutable request pointers.
    emit(&mut s, &mut n, 0x15, 0, 23, "1");
    exact(&mut s, &mut n, 0, "1");
    exact(&mut s, &mut n, 2, "48");
    emit(&mut s, &mut n, 0x20, 0, 0, "28");
    emit(&mut s, &mut n, 0x15, 1, 0, "0");
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    emit(&mut s, &mut n, 0x20, 0, 0, "24");
    for i in 0..5 {
        emit(&mut s, &mut n, 0x15, 5 - i, 0, &format!(".Lrequest{i}"));
    }
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    emit(&mut s, &mut n, 6, 0, 0, "0x7fff0000");
    allow(&mut s, &mut n, 3, &["1"]);
    allow(&mut s, &mut n, 0, &["0", ".Lresponse", "64"]);
    allow(&mut s, &mut n, 7, &[".Lpollfd", "1", "30000"]);
    allow(&mut s, &mut n, 60, &[]);
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    writeln!(s,".balign 8\n.Lfilter_program:\n  .short {n}\n  .zero 6\n  .quad .Lfilter\n.section .data\n.balign 8\n.Lpollfd: .long 0\n.short 1,0\n.section .bss\n.balign 8\n.Lresponse: .zero 64\n.Lstat: .zero 144\n.section .note.GNU-stack,\"\",@progbits").unwrap();
    s.push_str(&crate::codegen::db_handler_fragment(
        app.rollback_handler().expect("checked inner catch handler"),
    ));
    s
}
