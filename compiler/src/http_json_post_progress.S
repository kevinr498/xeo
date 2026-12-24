  mov QWORD PTR [rip+.Lpost_length],rax
  jmp .Lhttp_header
.Lpost_type_value:
  mov rax,r13
  sub rax,rbp
  cmp rax,16
  jne .Lhttp_bad
  lea rdi,[rip+.Lpost_type_value_text]
  mov rsi,rbp
  mov ecx,16
  repe cmpsb
  jne .Lhttp_bad
  jmp .Lhttp_header
.Lhttp_headers_done:
  cmp rax,r12
  jne .Lhttp_bad
  and r15d,49                     # exactly the three required headers
  cmp r15d,49
  jne .Lhttp_bad
  mov rax,QWORD PTR [rip+.Lpost_header_end]
  add rax,QWORD PTR [rip+.Lpost_length]
  jc .Lhttp_bad
  cmp rax,4096
  ja .Lhttp_bad
  mov QWORD PTR [rip+.Lpost_expected],rax
  mov r12,QWORD PTR [rip+.Lpost_received]
  mov r13,QWORD PTR [rip+.Lpost_attempts]
.Lpost_progress:
  cmp r12,QWORD PTR [rip+.Lpost_expected]
  ja .Lhttp_bad                  # observed trailing bytes
  jb .Lhttp_read                 # same total remaining attempts
