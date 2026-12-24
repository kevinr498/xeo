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
  cmp rax,14
  je .Lpost_name_length
  cmp rax,12
  je .Lpost_name_type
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
  jmp .Lhttp_value_start
.Lpost_name_length:
  lea rdi,[rip+.Lpost_header_length]
  mov rsi,rbp
  mov ecx,14
  repe cmpsb
  jne .Lhttp_bad
  mov r11d,16
  jmp .Lhttp_value_start
.Lpost_name_type:
  lea rdi,[rip+.Lpost_header_type]
  mov rsi,rbp
  mov ecx,12
  repe cmpsb
  jne .Lhttp_bad
  mov r11d,32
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
  cmp r11d,16
  je .Lpost_length_value
  cmp r11d,32
  je .Lpost_type_value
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
.Lpost_length_value:
  mov rax,r13
  sub rax,rbp
  cmp rax,2
  jne .Lhttp_bad
  movzx eax,BYTE PTR [rbp]
  sub eax,'0'
  cmp eax,9
  ja .Lhttp_bad
  imul eax,eax,10
  movzx edx,BYTE PTR [rbp+1]
  sub edx,'0'
  cmp edx,9
  ja .Lhttp_bad
  add eax,edx
