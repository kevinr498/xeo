# Private deterministic stop-the-world graph collector.
# Block: generation, occupied, mark, UInt64 value, left handle, right handle,
# two reserved zero words. Root table holds only compiler-assigned handles.
# Public compiler call entries preserve SysV callee-saved registers. Internal
# helper calls use a private scalar-only ABI (no aligned stack data or external
# calls). No runtime syscalls except fatal .Lexit.
.Lgc_root_addr:
  cmp rdi, 64
  jae .Lgc_invalid
  lea rax, [rip + .Lgc_roots]
  lea rax, [rax + rdi*8]
  ret
.Lgc_lookup:
  mov rcx, rdi
  and ecx, 2047
  jz .Lgc_invalid
  cmp rcx, .Lgc_count
  ja .Lgc_invalid
  dec rcx
  shl rcx, 6
  add rcx, QWORD PTR [rip + .Lgc_base]
  mov rdx, rdi
  shr rdx, 11
  jz .Lgc_invalid
  cmp rdx, QWORD PTR [rcx]
  jne .Lgc_invalid
  cmp QWORD PTR [rcx+8], 1
  jne .Lgc_invalid
  mov rax, rcx
  ret
.Lgc_root_handle:
  call .Lgc_root_addr
  mov rdi, QWORD PTR [rax]
  call .Lgc_lookup
  mov rax, rdi
  ret
.Lgc_root_block:
  call .Lgc_root_handle
  mov rdi, rax
  jmp .Lgc_lookup
.Lgc_clear:
  call .Lgc_root_addr
  mov QWORD PTR [rax], 0
  ret
.Lgc_alias:
  push rdi
  mov rdi, rsi
  call .Lgc_root_handle
  mov rsi, rax
  pop rdi
  call .Lgc_root_addr
  mov QWORD PTR [rax], rsi
  ret
.Lgc_left:
  mov edx, 32
  jmp .Lgc_child
.Lgc_right:
  mov edx, 40
.Lgc_child:
  push rdi
  push rdx
  mov rdi, rsi
  call .Lgc_root_block
  pop rdx
  mov rdi, QWORD PTR [rax+rdx]
  call .Lgc_lookup
  mov rsi, rdi
  pop rdi
  call .Lgc_root_addr
  mov QWORD PTR [rax], rsi
  ret
.Lgc_setLeft:
  mov edx, 32
  jmp .Lgc_set_edge
.Lgc_setRight:
  mov edx, 40
.Lgc_set_edge:
  push rdi
  push rdx
  mov rdi, rsi
  call .Lgc_root_handle
  mov rsi, rax
  pop rdx
  pop rdi
  push rdx
  call .Lgc_root_block
  pop rdx
  mov QWORD PTR [rax+rdx], rsi
  ret
.Lgc_clearLeft:
  mov edx, 32
  jmp .Lgc_clear_edge
.Lgc_clearRight:
  mov edx, 40
.Lgc_clear_edge:
  push rdx
  call .Lgc_root_block
  pop rdx
  mov QWORD PTR [rax+rdx], 0
  ret
.Lgc_value:
  call .Lgc_root_block
  mov rax, QWORD PTR [rax+24]
  ret
.Lgc_hasLeft:
  mov edx, 32
  jmp .Lgc_has_edge
.Lgc_hasRight:
  mov edx, 40
.Lgc_has_edge:
  push rdx
  call .Lgc_root_block
  pop rdx
  mov rdi, QWORD PTR [rax+rdx]
  xor eax,eax
  test rdi,rdi
  jz .Lgc_has_done
  call .Lgc_lookup
  mov eax,1
.Lgc_has_done:
  ret
.Lgc_create:
  push r12
  push r13
  push r14
  mov r12,rdi
  mov r13,rsi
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
  mov QWORD PTR [rax+48],0
  mov QWORD PTR [rax+56],0
  shl rdx,11
  inc rcx
  or rdx,rcx
  mov rsi,rdx
  mov rdi,r12
  call .Lgc_root_addr
  mov QWORD PTR [rax],rsi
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
# Mark a nonzero handle only after validation. Return 1 iff newly marked.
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
.Lgc_seed:
  cmp r12,64
  jae .Lgc_pass_start
  mov rdi,QWORD PTR [r14+r12*8]
  call .Lgc_mark
  inc r12
  jmp .Lgc_seed
# Fixed point: each nonterminal pass marks at least one previously unmarked
# occupied node. At most count+1 passes; every edge access is generation-checked.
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
  mov rdi,QWORD PTR [r14+32]
  call .Lgc_mark
  or r13d,eax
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
