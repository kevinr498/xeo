  # Closed canonical numeric request line. This runs after complete observed
  # header terminator check but before the shared strict header parser.
  cmp r12,30
  jb .Lhttp_bad
  mov rsi,rbx
  lea rdi,[rip+.Luint_line_prefix]
  mov ecx,18
  repe cmpsb
  jne .Lhttp_bad
  lea r14,[rbx+18]
  xor r13d,r13d
.Luint_scan:
  cmp r13,20
  ja .Lhttp_bad
  lea rax,[r14+11]
  lea rdx,[rbx+r12]
  cmp rax,rdx
  ja .Lhttp_bad
  mov al,BYTE PTR [r14]
  cmp al,32
  je .Luint_suffix
  cmp al,'0'
  jb .Lhttp_bad
  cmp al,'9'
  ja .Lhttp_bad
  inc r14
  inc r13
  jmp .Luint_scan
.Luint_suffix:
  test r13,r13
  jz .Lhttp_bad
  mov rsi,r14
  lea rdi,[rip+.Luint_line_suffix]
  mov ecx,11
  repe cmpsb
  jne .Lhttp_bad
  mov QWORD PTR [rip+.Luint_input_length],r13
  add r14,11
