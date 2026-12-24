# Private native input boundary; no raw token is a source-addressable value.
# InputError payload: 0 Io, 1 Empty, 2 Malformed, 3 Overflow,
# 4 TooLong, 5 Trailing, 6 MissingTerminator.
.section .text
.Linput_read:
  cmp QWORD PTR [rip+.Linput_state], 0
  jne .Linput_integrity
  xor r8d, r8d
  lea r9, [rip+.Linput_data]
.Linput_read_next:
  cmp r8, 22
  je .Linput_read_done
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Linput_byte]
  mov edx,1
  syscall
  test rax,rax
  je .Linput_read_done
  js .Linput_read_error
  cmp rax,1
  jne .Linput_integrity
  mov al,BYTE PTR [rip+.Linput_byte]
  mov BYTE PTR [r9+r8],al
  inc r8
  jmp .Linput_read_next
.Linput_read_error:
  mov QWORD PTR [rip+.Linput_io],1
.Linput_read_done:
  mov QWORD PTR [rip+.Linput_length],r8
  mov QWORD PTR [rip+.Linput_state],1
  ret

# Native aggregate ABI: rdi is caller-owned Result storage, two qwords.
.Linput_validate:
  cmp QWORD PTR [rip+.Linput_state],1
  jne .Linput_integrity
  mov QWORD PTR [rip+.Linput_state],2
  mov r8,rdi
  mov r9,QWORD PTR [rip+.Linput_length]
  cmp r9,22
  ja .Linput_integrity
  mov rax,QWORD PTR [rip+.Linput_io]
  cmp rax,1
  je .Linput_err_io
  test rax,rax
  jne .Linput_integrity
  test r9,r9
  je .Linput_err_empty
  lea rsi,[rip+.Linput_data]
  xor ecx,ecx
.Linput_find_lf:
  cmp rcx,r9
  je .Linput_no_lf
  cmp BYTE PTR [rsi+rcx],10
  je .Linput_has_lf
  inc rcx
  jmp .Linput_find_lf
.Linput_no_lf:
  cmp r9,20
  ja .Linput_err_long
  jmp .Linput_err_missing
.Linput_has_lf:
  lea rax,[rcx+1]
  cmp rax,r9
  jne .Linput_err_trailing
  test rcx,rcx
  je .Linput_err_empty
  cmp rcx,20
  ja .Linput_err_long
  cmp rcx,1
  je .Linput_value
  cmp BYTE PTR [rsi],48
  je .Linput_err_malformed
.Linput_value:
  mov r9,rcx
  xor ecx,ecx
  xor eax,eax
  mov r10d,10
.Linput_digit:
  movzx r11d,BYTE PTR [rsi+rcx]
  sub r11d,48
  cmp r11d,9
  ja .Linput_err_malformed
  mul r10
  test rdx,rdx
  jne .Linput_err_overflow
  add rax,r11
  jc .Linput_err_overflow
  inc rcx
  cmp rcx,r9
  jb .Linput_digit
  mov QWORD PTR [r8],0
  mov QWORD PTR [r8+8],rax
  jmp .Linput_clear
.Linput_err_io:
  xor eax,eax
  jmp .Linput_error
.Linput_err_empty:
  mov eax,1
  jmp .Linput_error
.Linput_err_malformed:
  mov eax,2
  jmp .Linput_error
.Linput_err_overflow:
  mov eax,3
  jmp .Linput_error
.Linput_err_long:
  mov eax,4
  jmp .Linput_error
.Linput_err_trailing:
  mov eax,5
  jmp .Linput_error
.Linput_err_missing:
  mov eax,6
.Linput_error:
  mov QWORD PTR [r8],1
  mov QWORD PTR [r8+8],rax
.Linput_clear:
  lea rdi,[rip+.Linput_data]
  xor eax,eax
  mov ecx,22
  rep stosb
  mov BYTE PTR [rip+.Linput_byte],0
  mov QWORD PTR [rip+.Linput_io],0
  mov QWORD PTR [rip+.Linput_length],0
  mov rax,r8
  ret
.Linput_integrity:
  mov edi,102
  jmp .Lexit

.section .bss
.balign 8
.Linput_state: .zero 8
.Linput_length: .zero 8
.Linput_io: .zero 8
.Linput_data: .zero 22
.Linput_byte: .zero 1
.balign 8
.Linput_stat: .zero 144
.section .text
