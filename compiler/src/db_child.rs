//! Private fixed-frame native broker child; no networking or filesystem
//! authority beyond two pre-authorized inherited pipe endpoints.
use crate::db::Application;
use std::fmt::Write;
pub const REQUEST_BYTES: usize = 48;
pub const RESPONSE_BYTES: usize = 56;
pub fn request(app: &Application, plan: &[u8; 32]) -> [u8; REQUEST_BYTES] {
    let mut out = [0; REQUEST_BYTES];
    out[..8].copy_from_slice(if app.handler().is_some() {
        b"XEOQ0002"
    } else {
        b"XEOQ0001"
    });
    out[8..40].copy_from_slice(plan);
    out[40..].copy_from_slice(&app.parameter_word().to_le_bytes());
    out
}
pub fn response(plan: &[u8; 32], status: u64, value: u64) -> [u8; RESPONSE_BYTES] {
    let mut out = [0; RESPONSE_BYTES];
    out[..8].copy_from_slice(b"XEOR0001");
    out[8..40].copy_from_slice(plan);
    out[40..48].copy_from_slice(&status.to_le_bytes());
    out[48..].copy_from_slice(&value.to_le_bytes());
    out
}
pub fn response_for(
    app: &Application,
    plan: &[u8; 32],
    status: u64,
    value: u64,
) -> [u8; RESPONSE_BYTES] {
    let mut out = response(plan, status, value);
    if app.handler().is_some() {
        out[..8].copy_from_slice(b"XEOR0002");
    }
    out
}
pub fn generate(app: &Application, plan: &[u8; 32]) -> String {
    let mut s = String::from(
        r#".intel_syntax noprefix
.section .text
.global _start
.type _start,@function
_start:
  and rsp,-16
  # fstat inherited descriptors: require FIFO endpoints (anonymous pipe
  # supplied by trusted broker). x86_64 Linux stat st_mode at offset 24.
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
  mov edx,48
  syscall
  cmp rax,48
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
  # Compare response magic and plan digest to immutable trusted prefix.
  cld
  lea rsi,[rip+.Lresponse]
  lea rdi,[rip+.Lreply_prefix]
  mov ecx,5
  repe cmpsq
  jne .Lprotocol_fail
  mov r12,[rip+.Lresponse+40]
  mov r13,[rip+.Lresponse+48]
  # Require exact one response frame then EOF.
  call .Lwait_response
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lresponse]
  mov edx,56
  syscall
  test rax,rax
  jne .Lprotocol_fail
  test r12,r12
  je .Lsuccess
  test r13,r13
  jne .Lprotocol_fail
  cmp r12,1
  je .Labsent
  cmp r12,2
  je .Ldb_fail
  jmp .Lprotocol_fail
.Lsuccess:
"#,
    );
    // Reject a noncanonical qword before comparing its value.
    if let crate::db::Scalar::Integer(i) = app.query().projection[0].ty.scalar {
        let ins = match (i.signed, i.bits) {
            (true, 8) => "movsx rax,r13b",
            (true, 16) => "movsx rax,r13w",
            (true, 32) => "movsxd rax,r13d",
            (false, 8) => "movzx eax,r13b",
            (false, 16) => "movzx eax,r13w",
            (false, 32) => "mov eax,r13d",
            (_, 64) => "",
            _ => unreachable!("checked integer width"),
        };
        if !ins.is_empty() {
            writeln!(s, "  {ins}\n  cmp rax,r13\n  jne .Lprotocol_fail").unwrap();
        }
    }
    if app.handler().is_some() {
        s.push_str(
            r#"  mov r12d,1
.Lhandler_call:
  sub rsp,16
  mov [rsp],r12
  mov [rsp+8],r13
  mov rdi,rsp
  call .Lfn0
  add rsp,16
  cmp rax,1
  je .Lhandler_true
  test rax,rax
  jne .Lprotocol_fail
  jmp .Lmismatch
.Lhandler_true:
  xor edi,edi
  jmp .Lexit
.Larithmetic_fail:
  mov edi,70
  jmp .Lexit
"#,
        );
    } else {
        writeln!(
            s,
            "  movabs rax,{}\n  cmp r13,rax\n  jne .Lmismatch\n  xor edi,edi\n  jmp .Lexit",
            app.expected_word().expect("checked assertion")
        )
        .unwrap();
    }
    s.push_str(
        r#".Lwait_response:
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
.Labsent:
"#,
    );
    if app.handler().is_some() {
        s.push_str("  xor r12d,r12d\n  jmp .Lhandler_call\n");
    } else {
        s.push_str("  mov edi,79\n  jmp .Lexit\n");
    }
    s.push_str(
        r#".Ldb_fail:
  mov edi,80
  jmp .Lexit
.Lprotocol_fail:
  mov edi,81
  jmp .Lexit
.Lmismatch:
  mov edi,82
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
    bytes(&mut s, &request(app, plan));
    s.push_str(".balign 8\n.Lreply_prefix:\n");
    bytes(&mut s, &response_for(app, plan, 0, 0)[..40]);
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
    allow(&mut s, &mut n, 1, &["1", ".Lrequest", "48"]);
    // Dispatch must reload syscall number after successful argument checks;
    // mismatches kill, nonmatching dispatches leave accumulator unchanged.
    allow(&mut s, &mut n, 3, &["1"]);
    allow(&mut s, &mut n, 0, &["0", ".Lresponse", "56"]);
    allow(&mut s, &mut n, 7, &[".Lpollfd", "1", "30000"]);
    allow(&mut s, &mut n, 60, &[]);
    emit(&mut s, &mut n, 6, 0, 0, "0x80000000");
    writeln!(s,".balign 8\n.Lfilter_program:\n  .short {n}\n  .zero 6\n  .quad .Lfilter\n.section .data\n.balign 8\n.Lpollfd: .long 0\n.short 1,0\n.section .bss\n.balign 8\n.Lresponse: .zero 56\n.Lstat: .zero 144\n.section .note.GNU-stack,\"\",@progbits").unwrap();
    if let Some(handler) = app.handler() {
        s.push_str(&crate::codegen::db_handler_fragment(handler));
    }
    s
}
