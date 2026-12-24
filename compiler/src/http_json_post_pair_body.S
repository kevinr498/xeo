  # Entire declared body present. Bound every digit scan by the actual
  # exclusive body end and 20 digits. Exact literal order, no reparsing.
  lea rsi,[rip+.Lrequest]
  add rsi,QWORD PTR [rip+.Lpost_header_end]
  lea r14,[rip+.Lrequest]
  add r14,QWORD PTR [rip+.Lpost_expected]
  lea rdi,[rip+.Lpost_pair_prefix]
  mov ecx,8
  repe cmpsb
  jne .Lhttp_bad
  xor r9d,r9d                    # left first, right second
  mov r10d,10
.Lpost_pair_parse:
  xor eax,eax
  xor ecx,ecx                    # digits in current field
.Lpost_pair_digit:
  cmp rsi,r14
  jae .Lhttp_bad
  movzx r11d,BYTE PTR [rsi]
  sub r11d,'0'
  cmp r11d,9
  ja .Lpost_pair_end
  cmp ecx,20
  jae .Lhttp_bad
  cmp ecx,1
  jne .Lpost_pair_accumulate
  test rax,rax                   # zero cannot have a second digit
  jz .Lhttp_bad
.Lpost_pair_accumulate:
  mul r10
  test rdx,rdx
  jne .Lhttp_bad
  add rax,r11
  jc .Lhttp_bad
  inc ecx
  inc rsi
  jmp .Lpost_pair_digit
.Lpost_pair_end:
  test ecx,ecx
  jz .Lhttp_bad
  test r9d,r9d
  jnz .Lpost_pair_right_done
  mov QWORD PTR [rip+.Lpost_left],rax
  lea rdx,[rsi+9]
  cmp rdx,r14
  jae .Lhttp_bad
  lea rdi,[rip+.Lpost_pair_separator]
  mov ecx,9
  repe cmpsb
  jne .Lhttp_bad
  mov r9d,1
  jmp .Lpost_pair_parse
.Lpost_pair_right_done:
  cmp BYTE PTR [rsi],'}'
  jne .Lhttp_bad
  lea rdx,[rsi+1]
  cmp rdx,r14
  jne .Lhttp_bad
  # Both exact canonical values and final delimiter now validated.
  # Ordinary compiler-sealed two-register ABI, left rdi / right rsi.
  mov rdi,QWORD PTR [rip+.Lpost_left]
  mov rsi,rax
  call .Lfn0

.section .rodata
.Lpost_line: .ascii "POST /number HTTP/1.1\r\n"
.Lpost_header_length: .ascii "content-length"
.Lpost_header_type: .ascii "content-type"
.Lpost_type_value_text: .ascii "application/json"
.Lpost_pair_prefix: .ascii "{\"left\":"
.Lpost_pair_separator: .ascii ",\"right\":"
.section .text
