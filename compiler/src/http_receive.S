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
  jz .Lhttp_read_fail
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
  cmp rcx, rdx                    # reject observed trailing bytes
  jne .Lhttp_bad
  cmp r12, 18
  jb .Lhttp_bad
