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
  .if .Lhttp_site
  # Exact bounded immutable request-line and response table.
  lea r13, [rip + .Lsite_route_table]
  mov edx, 3
.Lsite_route_try:
  mov rcx, QWORD PTR [r13 + 8]
  lea rax, [rcx + 2]
  cmp r12, rax
  jb .Lsite_route_next
  mov rsi, rbx
  mov rdi, QWORD PTR [r13]
  repe cmpsb
  jne .Lsite_route_next
  mov rax, QWORD PTR [r13 + 16]
  mov QWORD PTR [rip + .Lselected_response], rax
  mov rax, QWORD PTR [r13 + 24]
  mov QWORD PTR [rip + .Lselected_length], rax
  mov r14, QWORD PTR [r13 + 8]
  add r14, rbx
  jmp .Lsite_route_found
.Lsite_route_next:
  add r13, 32
  dec edx
  jnz .Lsite_route_try
  jmp .Lhttp_bad
.Lsite_route_found:
  .else
  lea rsi, [rip + .Lrequest]
  lea rdi, [rip + .Lrequest_line]
  mov ecx, 16
  repe cmpsb
  jne .Lhttp_bad
  # rbx=request start, r14=next line, r12=total, r15=seen flags
  lea r14, [rbx + 16]
  .endif
  lea r12, [rbx + r12]
  xor r15d, r15d
.Lhttp_header:
  lea rax, [r14 + 2]
  cmp rax, r12
  ja .Lhttp_bad
  cmp WORD PTR [r14], 0x0a0d
  je .Lhttp_headers_done
  mov rbp, r14                    # name start
  mov r13, r14                    # scan position
.Lhttp_name:
  cmp r13, r12
  jae .Lhttp_bad
  mov al, BYTE PTR [r13]
  cmp al, ':'
  je .Lhttp_name_done
  cmp al, 'A'
  jb .Lhttp_name_dash
  cmp al, 'Z'
  ja .Lhttp_name_lower
  or al, 32
  mov BYTE PTR [r13], al
.Lhttp_name_lower:
  cmp al, 'a'
  jb .Lhttp_name_dash
  cmp al, 'z'
  jbe .Lhttp_name_next
.Lhttp_name_dash:
  cmp al, '-'
  jne .Lhttp_bad
.Lhttp_name_next:
  inc r13
  jmp .Lhttp_name
.Lhttp_name_done:
  mov rax, r13
  sub rax, rbp
  cmp rax, 4
  je .Lhttp_name_host
  cmp rax, 10
  je .Lhttp_name_user_agent
  cmp rax, 6
  je .Lhttp_name_accept
  jmp .Lhttp_bad
.Lhttp_name_host:
  cmp DWORD PTR [rbp], 0x74736f68
  jne .Lhttp_bad
  mov r11d, 1
  jmp .Lhttp_value_start
.Lhttp_name_user_agent:
  # both user-agent and connection are ten-byte names
  lea rdi, [rip + .Lheader_user_agent]
  mov rsi, rbp
  mov ecx, 10
  repe cmpsb
  je .Lhttp_user_agent_ok
  lea rdi, [rip + .Lheader_connection]
  mov rsi, rbp
  mov ecx, 10
  repe cmpsb
  jne .Lhttp_bad
  mov r11d, 8
  jmp .Lhttp_value_start
.Lhttp_user_agent_ok:
  mov r11d, 2
  jmp .Lhttp_value_start
.Lhttp_name_accept:
  lea rdi, [rip + .Lheader_accept]
  mov rsi, rbp
  mov ecx, 6
  repe cmpsb
  jne .Lhttp_bad
  mov r11d, 4
.Lhttp_value_start:
  test r15d, r11d
  jnz .Lhttp_bad
  or r15d, r11d
  inc r13
.Lhttp_skip_space:
  cmp r13, r12
  jae .Lhttp_bad
  cmp BYTE PTR [r13], ' '
  jne .Lhttp_value_begin
  inc r13
  jmp .Lhttp_skip_space
.Lhttp_value_begin:
  mov rbp, r13
.Lhttp_value_scan:
  lea rax, [r13 + 2]
  cmp rax, r12
  ja .Lhttp_bad
  mov al, BYTE PTR [r13]
  cmp al, 13
  je .Lhttp_value_end
  cmp al, 32
  jb .Lhttp_bad
  cmp al, 126
  ja .Lhttp_bad
  inc r13
  jmp .Lhttp_value_scan
.Lhttp_value_end:
  cmp BYTE PTR [r13 + 1], 10
  jne .Lhttp_bad
  cmp r13, rbp
  je .Lhttp_bad
  lea r14, [r13 + 2]
  # No trailing OWS; strict narrower grammar. Host values exact approved local forms.
  cmp BYTE PTR [r13 - 1], ' '
  je .Lhttp_bad
  cmp r11d, 8
  je .Lhttp_connection_value
  cmp r11d, 1
  jne .Lhttp_header
  mov rax, r13
  sub rax, rbp
  lea rdi, [rip + .Lhost_table]
  mov edx, 4
.Lhttp_host_try:
  mov ecx, DWORD PTR [rdi]
  add rdi, 4
  cmp rax, rcx
  jne .Lhttp_host_next
  push rdi
  push rcx
  mov rsi, rbp
  repe cmpsb
  pop rcx
  pop rdi
  je .Lhttp_header
.Lhttp_host_next:
  add rdi, rcx
  dec edx
  jnz .Lhttp_host_try
  jmp .Lhttp_bad
.Lhttp_connection_value:
  mov rax, r13
  sub rax, rbp
  cmp rax, 5
  jne .Lhttp_bad
  mov eax, DWORD PTR [rbp]
  or eax, 0x20202020
  cmp eax, 0x736f6c63             # clos
  jne .Lhttp_bad
  mov al, BYTE PTR [rbp + 4]
  or al, 32
  cmp al, 'e'
  jne .Lhttp_bad
  jmp .Lhttp_header
.Lhttp_headers_done:
  cmp rax, r12
  jne .Lhttp_bad
  test r15d, 1
  jz .Lhttp_bad
  # Send fixed response via scratch buffer, advancing only by actual sent bytes.
  # Literal total <=2048; asset uses bounded 2048-byte chunks.
  .if .Lhttp_site
  mov r12, QWORD PTR [rip + .Lselected_response]
  mov r13, QWORD PTR [rip + .Lselected_length]
  test r12, r12
  jz .Lhttp_bad
  test r13, r13
  jz .Lhttp_bad
  .else
  lea r12, [rip + .Lpayload]
  mov r13d, OFFSET FLAT:.Lresponse_len
  .endif
  .if .Lhttp_asset
  mov r14d, 32
  .else
  mov r14d, 16
  .endif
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
