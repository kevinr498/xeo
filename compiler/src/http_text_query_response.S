  # Header validation has now completed unchanged, including exact Host,
  # allowlisted names and no observed request trailing bytes. Decode the
  # one field once; only uppercase %HH and raw unreserved ASCII are allowed.
  lea rsi,[rip+.Lrequest+16]
  mov r8,QWORD PTR [rip+.Lquery_encoded_length]
  cmp r8,384
  ja .Lhttp_bad
  lea rdi,[rip+.Lquery_decoded]
  xor ecx,ecx
  xor r9d,r9d
.Lquery_decode:
  cmp rcx,r8
  je .Lquery_decode_done
  movzx eax,BYTE PTR [rsi+rcx]
  inc rcx
  cmp al,37
  je .Lquery_percent
  cmp al,'A'
  jb .Lquery_raw_digit
  cmp al,'Z'
  jbe .Lquery_decoded_byte
  cmp al,'a'
  jb .Lquery_raw_other
  cmp al,'z'
  jbe .Lquery_decoded_byte
  jmp .Lquery_raw_other
.Lquery_raw_digit:
  cmp al,'0'
  jb .Lquery_raw_other
  cmp al,'9'
  jbe .Lquery_decoded_byte
.Lquery_raw_other:
  cmp al,'-'
  je .Lquery_decoded_byte
  cmp al,'.'
  je .Lquery_decoded_byte
  cmp al,'_'
  je .Lquery_decoded_byte
  cmp al,'~'
  je .Lquery_decoded_byte
  jmp .Lhttp_bad
.Lquery_percent:
  lea rdx,[rcx+2]
  cmp rdx,r8
  ja .Lhttp_bad
  movzx eax,BYTE PTR [rsi+rcx]
  call .Lquery_hex
  shl eax,4
  mov r11d,eax
  movzx eax,BYTE PTR [rsi+rcx+1]
  call .Lquery_hex
  or eax,r11d
  add rcx,2
.Lquery_decoded_byte:
  cmp eax,32
  jb .Lhttp_bad
  cmp eax,126
  ja .Lhttp_bad
  cmp r9,128
  jae .Lhttp_bad
  mov BYTE PTR [rdi+r9],al
  inc r9
  jmp .Lquery_decode
.Lquery_decode_done:
  # Complete validated printable ASCII decoded snapshot; only now escape.
  mov r8,r9
  lea r9,[rip+.Lquery_decoded]
  lea rdi,[rip+.Lquery_escaped]
  lea rdx,[rip+.Lquery_escaped_end]
  xor r10d,r10d
.Lquery_encode:
  cmp r10,r8
  je .Lquery_build_response
  mov al,BYTE PTR [r9+r10]
  cmp al,38
  je .Lquery_amp
  cmp al,60
  je .Lquery_lt
  cmp al,62
  je .Lquery_gt
  cmp al,34
  je .Lquery_quote
  cmp al,39
  je .Lquery_apostrophe
  cmp rdi,rdx
  jae .Lhttp_bad
  mov BYTE PTR [rdi],al
  inc rdi
  jmp .Lquery_encoded
.Lquery_amp:
  lea rsi,[rip+.Lquery_entity_amp]
  mov ecx,5
  jmp .Lquery_copy_entity
.Lquery_lt:
  lea rsi,[rip+.Lquery_entity_lt]
  mov ecx,4
  jmp .Lquery_copy_entity
.Lquery_gt:
  lea rsi,[rip+.Lquery_entity_gt]
  mov ecx,4
  jmp .Lquery_copy_entity
.Lquery_quote:
  lea rsi,[rip+.Lquery_entity_quote]
  mov ecx,6
  jmp .Lquery_copy_entity
.Lquery_apostrophe:
  lea rsi,[rip+.Lquery_entity_apostrophe]
  mov ecx,5
.Lquery_copy_entity:
  lea rax,[rdi+rcx]
  cmp rax,rdx
  ja .Lhttp_bad
  rep movsb
.Lquery_encoded:
  inc r10
  jmp .Lquery_encode
.Lquery_build_response:
  lea rsi,[rip+.Lquery_escaped]
  mov r13,rdi
  sub r13,rsi
  cmp r13,768
  ja .Lhttp_bad
  # Body length is always 106..874. Build canonical three decimal digits
  # from trusted lengths, never interpolate request data into a header.
  mov r11d,r13d
  add r11d,OFFSET FLAT:.Lquery_body_static_len
  cmp r11d,100
  jb .Lhttp_bad
  cmp r11d,999
  ja .Lhttp_bad
  lea rdi,[rip+.Lquery_response]
  lea rsi,[rip+.Lquery_header_prefix]
  mov ecx,OFFSET FLAT:.Lquery_header_prefix_len
  rep movsb
  mov eax,r11d
  xor edx,edx
  mov ecx,100
  div ecx
  add al,'0'
  stosb
  mov eax,edx
  xor edx,edx
  mov ecx,10
  div ecx
  add al,'0'
  stosb
  mov eax,edx
  add al,'0'
  stosb
  lea rsi,[rip+.Lquery_header_suffix]
  mov ecx,OFFSET FLAT:.Lquery_header_suffix_len
  rep movsb
  lea rsi,[rip+.Lquery_body_prefix]
  mov ecx,OFFSET FLAT:.Lquery_body_prefix_len
  rep movsb
  lea rsi,[rip+.Lquery_escaped]
  mov rcx,r13
  rep movsb
  lea rsi,[rip+.Lquery_body_suffix]
  mov ecx,OFFSET FLAT:.Lquery_body_suffix_len
  rep movsb
  lea r12,[rip+.Lquery_response]
  mov r13,rdi
  sub r13,r12
  test r13,r13
  jz .Lhttp_bad
  cmp r13,2048
  ja .Lhttp_bad
  mov r14d,16
  jmp .Lhttp_send
.Lquery_hex:
  cmp eax,'0'
  jb .Lhttp_bad
  cmp eax,'9'
  jbe .Lquery_hex_digit
  cmp eax,'A'
  jb .Lhttp_bad
  cmp eax,'F'
  ja .Lhttp_bad
  sub eax,55
  ret
.Lquery_hex_digit:
  sub eax,48
  ret

.section .rodata
.Lquery_line_prefix: .ascii "GET /text?value="
.Lquery_line_suffix: .ascii " HTTP/1.1\r\n"
.Lquery_entity_amp: .ascii "&amp;"
.Lquery_entity_lt: .ascii "&lt;"
.Lquery_entity_gt: .ascii "&gt;"
.Lquery_entity_quote: .ascii "&quot;"
.Lquery_entity_apostrophe: .ascii "&#39;"
.Lquery_header_prefix: .ascii "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "
.set .Lquery_header_prefix_len, .-.Lquery_header_prefix
.Lquery_header_suffix: .ascii "\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\r\n"
.set .Lquery_header_suffix_len, .-.Lquery_header_suffix
.Lquery_body_prefix: .ascii "<!doctype html><html><head><meta charset=\"utf-8\"><title>Xeo text</title></head><body><p>"
.set .Lquery_body_prefix_len, .-.Lquery_body_prefix
.Lquery_body_suffix: .ascii "</p></body></html>"
.set .Lquery_body_suffix_len, .-.Lquery_body_suffix
.set .Lquery_body_static_len, .Lquery_body_prefix_len+.Lquery_body_suffix_len
.if .Lquery_body_static_len < 100
  .error "query body length must always use three digits"
.endif
.if .Lquery_body_static_len+768 > 999
  .error "query body length must always use three digits"
.endif
.if .Lquery_header_prefix_len+3+.Lquery_header_suffix_len+.Lquery_body_static_len+768 > 2048
  .error "query response exceeds checked native buffer"
.endif
.section .text
