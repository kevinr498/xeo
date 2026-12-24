# Closed HTML text context, printable ASCII only; no source-addressable bytes.
.section .text
.Lhtml_text_read:
  cmp QWORD PTR [rip+.Lhtml_state],0
  jne .Lhtml_integrity
  xor r8d,r8d
  lea r9,[rip+.Lhtml_input]
.Lhtml_read_next:
  xor eax,eax
  xor edi,edi
  lea rsi,[rip+.Lhtml_read_byte]
  mov edx,1
  syscall
  test rax,rax
  je .Lhtml_read_done
  js .Lhtml_read_bad
  cmp rax,1
  jne .Lhtml_integrity
  cmp r8,128
  je .Lhtml_read_bad
  mov al,BYTE PTR [rip+.Lhtml_read_byte]
  mov BYTE PTR [r9+r8],al
  inc r8
  jmp .Lhtml_read_next
.Lhtml_read_bad:
  mov QWORD PTR [rip+.Lhtml_bad],1
.Lhtml_read_done:
  mov QWORD PTR [rip+.Lhtml_length],r8
  mov QWORD PTR [rip+.Lhtml_state],1
  ret

# The sink validates the complete EOF-terminated snapshot, then encodes all
# bytes into its private bounded output buffer before any write syscall.
.Lhtml_text_emit:
  cmp QWORD PTR [rip+.Lhtml_state],1
  jne .Lhtml_integrity
  mov QWORD PTR [rip+.Lhtml_state],2
  mov r8,QWORD PTR [rip+.Lhtml_length]
  cmp r8,128
  ja .Lhtml_integrity
  mov rax,QWORD PTR [rip+.Lhtml_bad]
  cmp rax,1
  ja .Lhtml_integrity
  test rax,rax
  jne .Lhtml_invalid
  lea r9,[rip+.Lhtml_input]
  xor ecx,ecx
.Lhtml_validate:
  cmp rcx,r8
  je .Lhtml_encode_begin
  movzx eax,BYTE PTR [r9+rcx]
  cmp eax,32
  jb .Lhtml_invalid
  cmp eax,126
  ja .Lhtml_invalid
  inc rcx
  jmp .Lhtml_validate
.Lhtml_encode_begin:
  lea rdi,[rip+.Lhtml_output]
  lea rdx,[rip+.Lhtml_output_end]
  xor r10d,r10d
.Lhtml_encode:
  cmp r10,r8
  je .Lhtml_write_begin
  mov al,BYTE PTR [r9+r10]
  cmp al,38
  je .Lhtml_amp
  cmp al,60
  je .Lhtml_lt
  cmp al,62
  je .Lhtml_gt
  cmp al,34
  je .Lhtml_quote
  cmp al,39
  je .Lhtml_apostrophe
  cmp rdi,rdx
  jae .Lhtml_integrity
  mov BYTE PTR [rdi],al
  inc rdi
  jmp .Lhtml_encoded
.Lhtml_amp:
  lea rsi,[rip+.Lhtml_entity_amp]
  mov ecx,5
  jmp .Lhtml_copy_entity
.Lhtml_lt:
  lea rsi,[rip+.Lhtml_entity_lt]
  mov ecx,4
  jmp .Lhtml_copy_entity
.Lhtml_gt:
  lea rsi,[rip+.Lhtml_entity_gt]
  mov ecx,4
  jmp .Lhtml_copy_entity
.Lhtml_quote:
  lea rsi,[rip+.Lhtml_entity_quote]
  mov ecx,6
  jmp .Lhtml_copy_entity
.Lhtml_apostrophe:
  lea rsi,[rip+.Lhtml_entity_apostrophe]
  mov ecx,5
.Lhtml_copy_entity:
  lea rax,[rdi+rcx]
  cmp rax,rdx
  ja .Lhtml_integrity
  rep movsb
.Lhtml_encoded:
  inc r10
  jmp .Lhtml_encode
.Lhtml_write_begin:
  lea r8,[rip+.Lhtml_output]
  mov r9,rdi
  sub r9,r8
  cmp r9,768
  ja .Lhtml_integrity
  xor r10d,r10d
.Lhtml_write_next:
  cmp r10,r9
  je .Lhtml_success
  mov al,BYTE PTR [r8+r10]
  mov BYTE PTR [rip+.Lhtml_write_byte],al
  mov eax,1
  mov edi,1
  lea rsi,[rip+.Lhtml_write_byte]
  mov edx,1
  syscall
  cmp rax,1
  jne .Lhtml_transport_fail
  inc r10
  jmp .Lhtml_write_next
.Lhtml_success:
  xor r8d,r8d
  jmp .Lhtml_clear
.Lhtml_invalid:
  mov r8d,104
  jmp .Lhtml_clear
.Lhtml_integrity:
  mov r8d,105
  jmp .Lhtml_clear
.Lhtml_transport_fail:
  mov r8d,74
.Lhtml_clear:
  lea rdi,[rip+.Lhtml_input]
  xor eax,eax
  mov ecx,898
  rep stosb
  mov QWORD PTR [rip+.Lhtml_length],0
  mov QWORD PTR [rip+.Lhtml_bad],0
  test r8d,r8d
  jz .Lhtml_return
  mov edi,r8d
  jmp .Lexit
.Lhtml_return:
  ret

.section .rodata
.balign 8
.Lhtml_sigpipe_ignore: .quad 1,0,0,0
.Lhtml_entity_amp: .ascii "&amp;"
.Lhtml_entity_lt: .ascii "&lt;"
.Lhtml_entity_gt: .ascii "&gt;"
.Lhtml_entity_quote: .ascii "&quot;"
.Lhtml_entity_apostrophe: .ascii "&#39;"
.section .bss
.balign 8
.Lhtml_state: .zero 8
.Lhtml_length: .zero 8
.Lhtml_bad: .zero 8
# Exact contiguous clear range: 128 input + 768 output + 2 syscall scratch.
.Lhtml_input: .zero 128
.Lhtml_output: .zero 768
.Lhtml_output_end:
.Lhtml_read_byte: .zero 1
.Lhtml_write_byte: .zero 1
.balign 8
.Lhtml_stat: .zero 144
.section .text
