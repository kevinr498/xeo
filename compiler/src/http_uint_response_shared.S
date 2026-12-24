  test r8,r8
  jz .Lhttp_bad
  cmp r8,20
  ja .Lhttp_bad
  cmp r8,1
  je .Luint_parse
  cmp BYTE PTR [rsi],'0'
  je .Lhttp_bad
.Luint_parse:
  xor eax,eax
  xor ecx,ecx
  mov r10d,10
.Luint_parse_digit:
  movzx r11d,BYTE PTR [rsi+rcx]
  sub r11d,'0'
  cmp r11d,9
  ja .Lhttp_bad
  mul r10
  test rdx,rdx
  jne .Lhttp_bad
  add rax,r11
  jc .Lhttp_bad
  inc rcx
  cmp rcx,r8
  jb .Luint_parse_digit

  # Actual ordinary checked typed IR machine function; rdi UInt64 argument,
  # rax UInt64 result. Its arithmetic failure label exits70 before response.
  mov rdi,rax
  call .Lfn0
