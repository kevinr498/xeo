# Private native runtime. Two opaque sequential 32-byte reads, one disclosure.
.section .text
.Lsecret_candidate:
  cmp QWORD PTR [rip+.Lsecret_state],0
  jne .Lsecret_integrity
  xor edi,edi
  lea rsi,[rip+.Lsecret_candidate_byte]
  lea r8,[rip+.Lsecret_candidate_buf]
  call .Lsecret_read32
  mov QWORD PTR [rip+.Lsecret_candidate_valid],rax
  mov QWORD PTR [rip+.Lsecret_state],1
  ret
.Lsecret_expected:
  cmp QWORD PTR [rip+.Lsecret_state],1
  jne .Lsecret_integrity
  mov edi,3
  lea rsi,[rip+.Lsecret_expected_byte]
  lea r8,[rip+.Lsecret_expected_buf]
  call .Lsecret_read32
  mov QWORD PTR [rip+.Lsecret_expected_valid],rax
  mov QWORD PTR [rip+.Lsecret_state],2
  ret
# Each read is exactly one byte to its fd-specific scratch.
# rdi=fd, rsi=scratch, r8=buffer; r9=successful stored byte count.
.Lsecret_read32:
  xor r9d,r9d
.Lsecret_read_next:
  xor eax,eax
  mov edx,1
  syscall
  test rax,rax
  js .Lsecret_read_invalid
  je .Lsecret_read_eof
  cmp rax,1
  jne .Lsecret_integrity
  cmp r9,32
  je .Lsecret_read_invalid
  mov al,BYTE PTR [rsi]
  mov BYTE PTR [r8+r9],al
  inc r9
  jmp .Lsecret_read_next
.Lsecret_read_eof:
  xor eax,eax
  cmp r9,32
  sete al
  ret
.Lsecret_read_invalid:
  xor eax,eax
  ret

# Hidden caller-owned two-qword Result<Bool,SecretInputError> destination.
.Lsecret_compare:
  cmp QWORD PTR [rip+.Lsecret_state],2
  jne .Lsecret_integrity
  mov QWORD PTR [rip+.Lsecret_state],3
  mov r8,rdi
  mov rax,QWORD PTR [rip+.Lsecret_candidate_valid]
  mov rdx,QWORD PTR [rip+.Lsecret_expected_valid]
  cmp rax,1
  ja .Lsecret_integrity
  cmp rdx,1
  ja .Lsecret_integrity
  and rax,rdx
  jz .Lsecret_compare_invalid
  # Fixed 32 iterations, fixed index progression, no branch on secret bytes.
  lea rsi,[rip+.Lsecret_candidate_buf]
  lea rdi,[rip+.Lsecret_expected_buf]
  xor ecx,ecx
  xor eax,eax
.Lsecret_equal_loop:
  mov dl,BYTE PTR [rsi+rcx]
  xor dl,BYTE PTR [rdi+rcx]
  or al,dl
  inc ecx
  cmp ecx,32
  jb .Lsecret_equal_loop
  test al,al
  sete al
  movzx eax,al
  mov QWORD PTR [r8],0
  mov QWORD PTR [r8+8],rax
  jmp .Lsecret_clear
.Lsecret_compare_invalid:
  mov QWORD PTR [r8],1
  mov QWORD PTR [r8+8],0
.Lsecret_clear:
  lea rdi,[rip+.Lsecret_candidate_buf]
  xor eax,eax
  mov ecx,66
  rep stosb
  mov QWORD PTR [rip+.Lsecret_candidate_valid],0
  mov QWORD PTR [rip+.Lsecret_expected_valid],0
  mov rax,r8
  ret
.Lsecret_integrity:
  mov edi,103
  jmp .Lexit
.section .bss
.balign 8
.Lsecret_state: .zero 8
.Lsecret_candidate_valid: .zero 8
.Lsecret_expected_valid: .zero 8
# Exact contiguous clear range: both fixed buffers and both byte scratch.
.Lsecret_candidate_buf: .zero 32
.Lsecret_expected_buf: .zero 32
.Lsecret_candidate_byte: .zero 1
.Lsecret_expected_byte: .zero 1
.balign 8
.Lsecret_stat: .zero 144
.section .text
