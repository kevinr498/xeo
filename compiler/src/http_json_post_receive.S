  # Accepted fd4 is nonblocking. Fixed scratch buffers only.
  cld
  mov DWORD PTR [rip + .Lpollfd], 4
  xor r12d, r12d                  # request byte count
  mov r13d, 16                    # bounded read attempts
.Lhttp_read:
  test r13d, r13d
  jz .Lhttp_read_fail
  dec r13d
  mov WORD PTR [rip + .Lpollfd + 4], 1
  mov WORD PTR [rip + .Lpollfd + 6], 0
  mov eax, 7
  lea rdi, [rip + .Lpollfd]
  mov esi, 1
  mov edx, 500
  syscall
  cmp rax, 1
  jne .Lhttp_read_fail
  test WORD PTR [rip + .Lpollfd + 6], 1
  jnz .Lpost_recv
  test WORD PTR [rip + .Lpollfd + 6], 16  # peer HUP without readable bytes
  jnz .Lhttp_bad
  jmp .Lhttp_read_fail
.Lpost_recv:
  mov eax, 45                     # recvfrom
  mov edi, 4
  lea rsi, [rip + .Lrecv_chunk]
  mov edx, 512
  xor r10d, r10d
  xor r8d, r8d
  xor r9d, r9d
  syscall
  cmp rax, -11                    # EAGAIN
  je .Lhttp_read
  cmp rax, -4                     # EINTR
  je .Lhttp_read
  test rax, rax
  jle .Lhttp_bad
  cmp rax, 512
  ja .Lhttp_bad
  lea rdx, [r12 + rax]
  cmp rdx, 4096
  ja .Lhttp_bad
  lea rsi, [rip + .Lrecv_chunk]
  lea rdi, [rip + .Lrequest]
  add rdi, r12
  mov rcx, rax
  rep movsb
  mov r12, rdx
  cmp QWORD PTR [rip+.Lpost_expected],0
  jne .Lpost_progress
  cmp r12, 4
  jb .Lhttp_read
  lea rbx, [rip + .Lrequest]
  xor ecx, ecx
  lea rdx, [r12 - 4]
.Lhttp_find_end:
  cmp DWORD PTR [rbx + rcx], 0x0a0d0a0d
  je .Lhttp_found_end
  inc rcx
  cmp rcx, rdx
  jbe .Lhttp_find_end
  cmp r12, 4096
  jb .Lhttp_read
  jmp .Lhttp_bad
.Lhttp_found_end:
  # Save received bytes and remaining polls before the header parser reuses
  # the registers.  Header parser is bounded by the first terminator only.
  mov QWORD PTR [rip+.Lpost_received],r12
  mov QWORD PTR [rip+.Lpost_attempts],r13
  lea r12,[rcx+4]
  mov QWORD PTR [rip+.Lpost_header_end],r12
  cmp r12,23
  jb .Lhttp_bad
  mov rsi,rbx
  lea rdi,[rip+.Lpost_line]
  mov ecx,23
  repe cmpsb
  jne .Lhttp_bad
  lea r14,[rbx+23]
