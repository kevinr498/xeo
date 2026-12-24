  # The initial receive/end check is unchanged. Exactly one fixed GET route
  # and one named query field; no arbitrary path, delimiters or handler.
  cmp r12,27
  jb .Lhttp_bad
  mov rsi,rbx
  lea rdi,[rip+.Lquery_line_prefix]
  mov ecx,16
  repe cmpsb
  jne .Lhttp_bad
  lea r14,[rbx+16]
  xor r13d,r13d
.Lquery_scan:
  cmp r13,384
  ja .Lhttp_bad
  lea rax,[r14+11]
  lea rdx,[rbx+r12]
  cmp rax,rdx
  ja .Lhttp_bad
  mov al,BYTE PTR [r14]
  cmp al,32
  je .Lquery_suffix
  cmp al,33
  jb .Lhttp_bad
  cmp al,126
  ja .Lhttp_bad
  inc r14
  inc r13
  jmp .Lquery_scan
.Lquery_suffix:
  mov rsi,r14
  lea rdi,[rip+.Lquery_line_suffix]
  mov ecx,11
  repe cmpsb
  jne .Lhttp_bad
  mov QWORD PTR [rip+.Lquery_encoded_length],r13
  add r14,11
