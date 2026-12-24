# Local affine single-block vector. Header is the existing generation + occupied
# word count. Payload qword0: magic|canonical repr descriptor, 1 len, 2 cap,
# then cap scalar words. No relocation, no exposed heap address.
# Private scalar ABI: rdi handle, rsi first operand, rdx second, rcx descriptor.
# On validation: r10 block, r9 len, r11 cap; preserve rsi/rdx/rcx.
.Lheap_vec_validate:
  cmp rcx,255
  ja .Lheap_invalid
  cmp ecx,1
  je .Lheap_vec_descriptor_ok
  mov eax,ecx
  and eax,127
  cmp eax,8
  je .Lheap_vec_descriptor_ok
  cmp eax,16
  je .Lheap_vec_descriptor_ok
  cmp eax,32
  je .Lheap_vec_descriptor_ok
  cmp eax,64
  jne .Lheap_invalid
.Lheap_vec_descriptor_ok:
  mov r8,rdi
  and r8d,127
  jz .Lheap_invalid
  cmp r8,.Lheap_block_count
  ja .Lheap_invalid
  dec r8
  shl r8,10
  add r8,QWORD PTR [rip+.Lheap_base]
  mov r10,r8
  mov r8,rdi
  shr r8,7
  jz .Lheap_invalid
  cmp r8,QWORD PTR [r10]
  jne .Lheap_invalid
  mov r11,QWORD PTR [r10+32]
  cmp r11,1
  jb .Lheap_invalid
  cmp r11,61
  ja .Lheap_invalid
  lea rax,[r11+3]
  cmp rax,QWORD PTR [r10+8]
  jne .Lheap_invalid
  mov r9,QWORD PTR [r10+24]
  cmp r9,r11
  ja .Lheap_invalid
  mov rax,0x58454f5645430000
  or rax,rcx
  cmp rax,QWORD PTR [r10+16]
  jne .Lheap_invalid
  ret
# rdi exact scalar word, rcx validated repr descriptor. Preserve vector state
# and operands; Bool 0/1, narrow sign/zero extension, all full-width words.
.Lheap_vec_scalar:
  cmp ecx,1
  je .Lheap_vec_bool
  mov eax,ecx
  and eax,127
  cmp eax,64
  je .Lheap_vec_scalar_done
  mov r8d,ecx
  push rcx
  mov ecx,64
  sub ecx,eax
  mov rax,rdi
  shl rax,cl
  test r8d,128
  jnz .Lheap_vec_scalar_signed
  shr rax,cl
  jmp .Lheap_vec_scalar_compare
.Lheap_vec_scalar_signed:
  sar rax,cl
.Lheap_vec_scalar_compare:
  pop rcx
  cmp rax,rdi
  jne .Lheap_invalid
.Lheap_vec_scalar_done:
  ret
.Lheap_vec_bool:
  cmp rdi,1
  ja .Lheap_invalid
  ret
.Lheap_vec_len:
  call .Lheap_vec_validate
  mov rax,r9
  ret
.Lheap_vec_capacity:
  call .Lheap_vec_validate
  mov rax,r11
  ret
.Lheap_vec_at:
  call .Lheap_vec_validate
  cmp rsi,r9
  jae .Lheap_vec_bounds
  mov rdi,QWORD PTR [r10+rsi*8+40]
  call .Lheap_vec_scalar
  mov rax,rdi
  ret
.Lheap_vec_push:
  call .Lheap_vec_validate
  cmp r9,r11
  jae .Lheap_vec_bounds
  mov rdi,rsi
  call .Lheap_vec_scalar
  mov QWORD PTR [r10+r9*8+40],rdi
  inc r9
  mov QWORD PTR [r10+24],r9
  xor eax,eax
  ret
.Lheap_vec_set:
  call .Lheap_vec_validate
  cmp rsi,r9
  jae .Lheap_vec_bounds
  mov rdi,rdx
  call .Lheap_vec_scalar
  mov QWORD PTR [r10+rsi*8+40],rdi
  xor eax,eax
  ret
.Lheap_vec_pop:
  call .Lheap_vec_validate
  test r9,r9
  jz .Lheap_vec_bounds
  dec r9
  mov rdi,QWORD PTR [r10+r9*8+40]
  call .Lheap_vec_scalar
  mov QWORD PTR [r10+r9*8+40],0
  mov QWORD PTR [r10+24],r9
  mov rax,rdi
  ret
.Lheap_vec_bounds:
  mov edi,101
  jmp .Lexit
