.Lhttp_send:
  test r13, r13
  jz .Lhttp_success
  test r14d, r14d
  jz .Lhttp_send_fail
  dec r14d
  mov WORD PTR [rip + .Lpollfd + 4], 4
  mov WORD PTR [rip + .Lpollfd + 6], 0
  mov eax, 7
  lea rdi, [rip + .Lpollfd]
  mov esi, 1
  mov edx, 500
  syscall
  cmp rax, 1
  jne .Lhttp_send_fail
  test WORD PTR [rip + .Lpollfd + 6], 4
  jz .Lhttp_send_fail
  mov rsi, r12
  lea rdi, [rip + .Lsend_chunk]
  .if .Lhttp_asset
  mov r15, r13
  cmp r15, 2048
  jbe .Lhttp_asset_chunk
  mov r15d, 2048
.Lhttp_asset_chunk:
  mov rcx, r15
  .else
  mov rcx, r13
  .endif
  rep movsb
  mov eax, 44
  mov edi, 4
  lea rsi, [rip + .Lsend_chunk]
  .if .Lhttp_asset
  mov rdx, r15
  .else
  mov rdx, r13
  .endif
  mov r10d, 0x4000
  xor r8d, r8d
  xor r9d, r9d
  syscall
  cmp rax, -11
  je .Lhttp_send
  cmp rax, -4
  je .Lhttp_send
  test rax, rax
  jle .Lhttp_send_fail
  .if .Lhttp_asset
  cmp rax, r15
  .else
  cmp rax, r13
  .endif
  ja .Lhttp_send_fail
  add r12, rax
  sub r13, rax
  jmp .Lhttp_send
.Lhttp_bad:
  mov edi, 76
  .if .Lhttp_many
  jmp .Lhttp_connection_done
  .else
  jmp .Lexit
  .endif
.Lhttp_success:
  .if .Lhttp_many
  xor edi, edi
  jmp .Lhttp_connection_done
.Lhttp_read_fail:
  mov edi, 75
  jmp .Lhttp_connection_done
.Lhttp_send_fail:
  mov edi, 74
.Lhttp_connection_done:
  # Record first connection failure; all accepted sockets count against budget.
  test edi, edi
  jz .Lhttp_close_peer
  cmp DWORD PTR [rip + .Lfirst_connection_failure], 0
  jne .Lhttp_close_peer
  mov DWORD PTR [rip + .Lfirst_connection_failure], edi
.Lhttp_close_peer:
  mov eax, 3
  mov edi, 4
  syscall
  test rax, rax
  jne .Lhttp_close_fail
  dec DWORD PTR [rip + .Lremaining_connections]
  jz .Lhttp_service_done
  # Clear all per-connection memory before accepting the next one.
  xor eax, eax
  lea rdi, [rip + .Lrequest]
  .if .Lhttp_site
  mov ecx, 4096+512+2048+16
  .else
  mov ecx, 4096+512+2048
  .endif
  rep stosb
  mov DWORD PTR [rip + .Lpollfd], 3
  mov DWORD PTR [rip + .Lpollfd + 4], 1
  jmp .Laccept_next
.Lhttp_service_done:
  mov edi, DWORD PTR [rip + .Lfirst_connection_failure]
  jmp .Lexit
.Lhttp_close_fail:
  mov edi, 77
  jmp .Lexit
  .else
  .set .Lhttp_read_fail, .Lwait_fail
  .set .Lhttp_send_fail, .Lsend_fail
  .endif
