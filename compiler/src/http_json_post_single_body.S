  # Complete exact declared body, no further recv or header parsing.
  lea rsi,[rip+.Lrequest]
  add rsi,QWORD PTR [rip+.Lpost_header_end]
  lea rdi,[rip+.Lpost_body_prefix]
  mov ecx,9
  repe cmpsb
  jne .Lhttp_bad
  mov r8,QWORD PTR [rip+.Lpost_length]
  sub r8,10
  cmp BYTE PTR [rsi+r8],'}'
  jne .Lhttp_bad
.section .rodata
.Lpost_line: .ascii "POST /number HTTP/1.1\r\n"
.Lpost_header_length: .ascii "content-length"
.Lpost_header_type: .ascii "content-type"
.Lpost_type_value_text: .ascii "application/json"
.Lpost_body_prefix: .ascii "{\"value\":"
.section .text
