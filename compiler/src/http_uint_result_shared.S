
  # Canonical JSON scalar body: convert actual result into at most 20 base10
  # digits backwards in private scratch, including exactly one zero digit.
  lea r8,[rip+.Luint_digits_end]
  xor r9d,r9d
  mov r10d,10
.Luint_result_digit:
  cmp r9,20
  jae .Lhttp_bad
  xor edx,edx
  div r10
  add dl,'0'
  dec r8
  mov BYTE PTR [r8],dl
  inc r9
  test rax,rax
  jne .Luint_result_digit

  # Build the complete response before any send syscall. Content-Length is
  # one or two decimal digits from actual body byte count, never request text.
  lea rdi,[rip+.Luint_response]
  lea rsi,[rip+.Luint_header_prefix]
  mov ecx,OFFSET FLAT:.Luint_header_prefix_len
  rep movsb
  mov rax,r9
  xor edx,edx
  div r10
  test eax,eax
  jz .Luint_content_ones
  add al,'0'
  stosb
.Luint_content_ones:
  mov eax,edx
  add al,'0'
  stosb
  lea rsi,[rip+.Luint_header_suffix]
  mov ecx,OFFSET FLAT:.Luint_header_suffix_len
  rep movsb
  mov rsi,r8
  mov rcx,r9
  rep movsb
  lea r12,[rip+.Luint_response]
  mov r13,rdi
  sub r13,r12
  test r13,r13
  jz .Lhttp_bad
  cmp r13,2048
  ja .Lhttp_bad
  mov r14d,16
  jmp .Lhttp_send

.section .rodata
.Luint_line_prefix: .ascii "GET /number?value="
.Luint_line_suffix: .ascii " HTTP/1.1\r\n"
.Luint_header_prefix: .ascii "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: "
.set .Luint_header_prefix_len, .-.Luint_header_prefix
.Luint_header_suffix: .ascii "\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n"
.set .Luint_header_suffix_len, .-.Luint_header_suffix
.if .Luint_header_prefix_len+2+.Luint_header_suffix_len+20 > 2048
  .error "numeric query response exceeds checked native buffer"
.endif
.section .text
