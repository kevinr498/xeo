# Typed homogeneous graph collector. Same fixed 64-byte geometry as v1.
# +48 = exact canonical logical type tag; +56 = reserved zero.
# Public entries preserve native callee-saved registers. Private helpers use
# scalar-only internal ABI, no external calls or aligned stack data.
# rdi root index -> rax root address, edx exact expected tag (nonzero).
.Lgc_root_addr:
  cmp rdi,64
  jae .Lgc_invalid
  lea r8,[rip+.Lgc_root_types]
  movzx edx,BYTE PTR [r8+rdi]
  test edx,edx
  jz .Lgc_invalid
  cmp edx,.Lgc_type_count
  ja .Lgc_invalid
  lea rax,[rip+.Lgc_roots]
  lea rax,[rax+rdi*8]
  ret
# rdx tag, rsi payload; check canonical qword. Preserve rax/rdi/rsi/rdx.
.Lgc_payload:
  test rdx,rdx
  jz .Lgc_invalid
  cmp rdx,.Lgc_type_count
  ja .Lgc_invalid
  lea r8,[rip+.Lgc_descriptors]
  movzx r9d,BYTE PTR [r8+rdx]
  cmp r9d,1
  je .Lgc_payload_bool
  mov ecx,r9d
  and ecx,127
  cmp ecx,64
  je .Lgc_payload_done
  cmp ecx,8
  je .Lgc_payload_width
  cmp ecx,16
  je .Lgc_payload_width
  cmp ecx,32
  jne .Lgc_invalid
.Lgc_payload_width:
  neg ecx
  add ecx,64
  mov r10,rsi
  shl r10,cl
  test r9d,128
  jnz .Lgc_payload_signed
  shr r10,cl
  jmp .Lgc_payload_compare
.Lgc_payload_signed:
  sar r10,cl
.Lgc_payload_compare:
  cmp r10,rsi
  jne .Lgc_invalid
.Lgc_payload_done:
  ret
.Lgc_payload_bool:
  cmp rsi,1
  ja .Lgc_invalid
  ret
# rdi handle, rdx expected exact type tag -> rax block. Preserve rdi/rsi/rdx.
.Lgc_lookup:
  mov rcx,rdi
  and ecx,2047
  jz .Lgc_invalid
  cmp rcx,.Lgc_count
  ja .Lgc_invalid
  dec rcx
  shl rcx,6
  add rcx,QWORD PTR [rip+.Lgc_base]
  mov r8,rdi
  shr r8,11
  jz .Lgc_invalid
  cmp r8,QWORD PTR [rcx]
  jne .Lgc_invalid
  cmp QWORD PTR [rcx+8],1
  jne .Lgc_invalid
  cmp rdx,QWORD PTR [rcx+48]
  jne .Lgc_invalid
  cmp QWORD PTR [rcx+56],0
  jne .Lgc_invalid
  mov rax,rcx
  push rsi
  mov rsi,QWORD PTR [rax+24]
  call .Lgc_payload
  pop rsi
  ret
.Lgc_root_handle:
  call .Lgc_root_addr
  mov rdi,QWORD PTR [rax]
  call .Lgc_lookup
  mov rax,rdi
  ret
.Lgc_root_block:
  call .Lgc_root_addr
  mov rdi,QWORD PTR [rax]
  jmp .Lgc_lookup
.Lgc_clear:
  call .Lgc_root_addr
  mov QWORD PTR [rax],0
  ret
.Lgc_alias:
  push rdi
  mov rdi,rsi
  call .Lgc_root_handle
  mov rsi,rax
  mov r11,rdx
  pop rdi
  call .Lgc_root_addr
  cmp r11,rdx
  jne .Lgc_invalid
  mov QWORD PTR [rax],rsi
  ret
.Lgc_left:
  mov ecx,32
  jmp .Lgc_child
.Lgc_right:
  mov ecx,40
.Lgc_child:
  push rdi
  push rcx
  mov rdi,rsi
  call .Lgc_root_block
  pop rcx
  mov rdi,QWORD PTR [rax+rcx]
  call .Lgc_lookup
  mov rsi,rdi
  mov r11,rdx
  pop rdi
  call .Lgc_root_addr
  cmp r11,rdx
  jne .Lgc_invalid
  mov QWORD PTR [rax],rsi
  ret
.Lgc_setLeft:
  mov ecx,32
  jmp .Lgc_set_edge
.Lgc_setRight:
  mov ecx,40
.Lgc_set_edge:
  push rdi
  push rcx
  mov rdi,rsi
  call .Lgc_root_handle
  mov rsi,rax
  mov r11,rdx
  pop rcx
  pop rdi
  push rcx
  push r11
  call .Lgc_root_block
  pop r11
  pop rcx
  cmp r11,rdx
  jne .Lgc_invalid
  mov QWORD PTR [rax+rcx],rsi
  ret
.Lgc_clearLeft:
  mov ecx,32
  jmp .Lgc_clear_edge
.Lgc_clearRight:
  mov ecx,40
.Lgc_clear_edge:
  push rcx
  call .Lgc_root_block
  pop rcx
  mov QWORD PTR [rax+rcx],0
  ret
# rsi supplied per-type intrinsic tag, not arbitrary source.
.Lgc_value:
  call .Lgc_root_block
  cmp rdx,rsi
  jne .Lgc_invalid
  mov rax,QWORD PTR [rax+24]
  ret
.Lgc_hasLeft:
  mov ecx,32
  jmp .Lgc_has_edge
.Lgc_hasRight:
  mov ecx,40
.Lgc_has_edge:
  push rcx
  call .Lgc_root_block
  pop rcx
  mov rdi,QWORD PTR [rax+rcx]
  xor eax,eax
  test rdi,rdi
  jz .Lgc_has_done
  call .Lgc_lookup
  mov eax,1
.Lgc_has_done:
  ret
# rdi destination root, rsi canonical scalar, rdx sealed expected tag.
.Lgc_create:
  push r12
  push r13
  push r14
  push r15
  mov r12,rdi
  mov r13,rsi
  mov r15,rdx
  call .Lgc_root_addr
  cmp r15,rdx
  jne .Lgc_invalid
  call .Lgc_payload
  xor r14d,r14d
.Lgc_scan_start:
  xor ecx,ecx
  mov rax,QWORD PTR [rip+.Lgc_base]
.Lgc_scan:
  cmp rcx,.Lgc_count
  jae .Lgc_pressure
  cmp QWORD PTR [rax+8],0
  je .Lgc_free_candidate
  cmp QWORD PTR [rax+8],1
  jne .Lgc_invalid
  jmp .Lgc_scan_next
.Lgc_free_candidate:
  cmp QWORD PTR [rax+48],0
  jne .Lgc_invalid
  cmp QWORD PTR [rax+56],0
  jne .Lgc_invalid
  mov rdx,QWORD PTR [rax]
  mov rsi,0x1fffffffffffff
  cmp rdx,rsi
  ja .Lgc_invalid
  je .Lgc_scan_next
  inc rdx
  mov QWORD PTR [rax],rdx
  mov QWORD PTR [rax+8],1
  mov QWORD PTR [rax+16],0
  mov QWORD PTR [rax+24],r13
  mov QWORD PTR [rax+32],0
  mov QWORD PTR [rax+40],0
  mov QWORD PTR [rax+48],r15
  mov QWORD PTR [rax+56],0
  shl rdx,11
  inc rcx
  or rdx,rcx
  mov rsi,rdx
  mov rdi,r12
  call .Lgc_root_addr
  cmp rdx,r15
  jne .Lgc_invalid
  mov QWORD PTR [rax],rsi
  pop r15
  pop r14
  pop r13
  pop r12
  ret
.Lgc_scan_next:
  inc rcx
  add rax,64
  jmp .Lgc_scan
.Lgc_pressure:
  test r14d,r14d
  jnz .Lgc_exhausted
  mov r14d,1
  call .Lgc_collect
  jmp .Lgc_scan_start
# Mark a nonzero handle only after exact generation, tag, canonical payload.
.Lgc_mark:
  test rdi,rdi
  jz .Lgc_mark_no
  call .Lgc_lookup
  cmp QWORD PTR [rax+16],0
  je .Lgc_mark_new
  cmp QWORD PTR [rax+16],1
  jne .Lgc_invalid
.Lgc_mark_no:
  xor eax,eax
  ret
.Lgc_mark_new:
  mov QWORD PTR [rax+16],1
  mov eax,1
  ret
.Lgc_collect:
  push r12
  push r13
  push r14
  push r15
  xor r12d,r12d
  lea r14,[rip+.Lgc_roots]
  lea r15,[rip+.Lgc_root_types]
.Lgc_seed:
  cmp r12,64
  jae .Lgc_pass_start
  mov rdi,QWORD PTR [r14+r12*8]
  movzx edx,BYTE PTR [r15+r12]
  call .Lgc_mark
  inc r12
  jmp .Lgc_seed
# Every nonterminal pass marks at least one new node. Edges must have
# the same exact logical type as their parent, even if representation matches.
.Lgc_pass_start:
  xor r12d,r12d
  xor r13d,r13d
  mov r14,QWORD PTR [rip+.Lgc_base]
.Lgc_pass:
  cmp r12,.Lgc_count
  jae .Lgc_pass_end
  cmp QWORD PTR [r14+8],0
  je .Lgc_pass_next
  cmp QWORD PTR [r14+8],1
  jne .Lgc_invalid
  cmp QWORD PTR [r14+16],0
  je .Lgc_pass_next
  cmp QWORD PTR [r14+16],1
  jne .Lgc_invalid
  mov rdx,QWORD PTR [r14+48]
  mov rdi,QWORD PTR [r14+32]
  call .Lgc_mark
  or r13d,eax
  mov rdx,QWORD PTR [r14+48]
  mov rdi,QWORD PTR [r14+40]
  call .Lgc_mark
  or r13d,eax
.Lgc_pass_next:
  inc r12
  add r14,64
  jmp .Lgc_pass
.Lgc_pass_end:
  test r13d,r13d
  jnz .Lgc_pass_start
  xor r12d,r12d
  mov r14,QWORD PTR [rip+.Lgc_base]
.Lgc_sweep:
  cmp r12,.Lgc_count
  jae .Lgc_done
  cmp QWORD PTR [r14+8],0
  je .Lgc_sweep_next
  cmp QWORD PTR [r14+16],1
  je .Lgc_survivor
  mov QWORD PTR [r14+8],0
  mov QWORD PTR [r14+24],0
  mov QWORD PTR [r14+32],0
  mov QWORD PTR [r14+40],0
  mov QWORD PTR [r14+48],0
  mov QWORD PTR [r14+56],0
.Lgc_survivor:
  mov QWORD PTR [r14+16],0
.Lgc_sweep_next:
  inc r12
  add r14,64
  jmp .Lgc_sweep
.Lgc_done:
  pop r15
  pop r14
  pop r13
  pop r12
  ret
.Lgc_invalid:
  mov edi,99
  jmp .Lexit
.Lgc_exhausted:
  mov edi,100
  jmp .Lexit
