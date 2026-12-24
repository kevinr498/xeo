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
