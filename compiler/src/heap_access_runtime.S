# Closed fixed-block access helpers, linked only for checked peek/replace.
# rdi sealed owner handle; rsi compiler-private frame buffer; rdx exact words.
# Return r10 block, preserve rsi/rdx; validate exact occupancy and generation.
.Lheap_access_validate:
  test rsi,rsi
  jz .Lheap_invalid
  cmp rdx,1
  jb .Lheap_invalid
  cmp rdx,64
  ja .Lheap_invalid
  mov rcx,rdi
  and ecx,127
  test rcx,rcx
  jz .Lheap_invalid
  cmp rcx,.Lheap_block_count
  ja .Lheap_invalid
  dec rcx
  shl rcx,10
  add rcx,QWORD PTR [rip+.Lheap_base]
  mov r10,rcx
  mov r8,rdi
  shr r8,7
  test r8,r8
  jz .Lheap_invalid
  cmp r8,QWORD PTR [r10]
  jne .Lheap_invalid
  cmp rdx,QWORD PTR [r10+8]
  jne .Lheap_invalid
  ret
.Lheap_peek:
  call .Lheap_access_validate
  cld
  mov rdi,rsi
  lea rsi,[r10+16]
  mov rcx,rdx
  rep movsq
  ret
.Lheap_replace:
  call .Lheap_access_validate
  # Source is a compiler-known initialized stack snapshot, never the heap.
  # Clear entire payload (including padding), then copy exact declared words.
  # Neither generation nor occupied-word header changes.
  mov r11,rsi
  cld
  lea rdi,[r10+16]
  xor eax,eax
  mov ecx,64
  rep stosq
  lea rdi,[r10+16]
  mov rsi,r11
  mov rcx,rdx
  rep movsq
  ret
