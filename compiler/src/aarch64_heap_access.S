// Checked copy-only access. x0 opaque handle, x1 private initialized frame
// buffer, x2 exact qword count. No address escapes; preserve header/liveness.
// The common leaf path uses caller-saved registers only, no nested calls.
.Lheap_peek:
  mov x8,xzr
  b .Lheap_access_validate
.Lheap_replace:
  mov x8,#1
.Lheap_access_validate:
  cbz x1,.Lheap_invalid
  tst x1,#7
  b.ne .Lheap_invalid
  cmp x2,#1
  b.lo .Lheap_invalid
  cmp x2,#64
  b.hi .Lheap_invalid
  and x9,x0,#127
  cbz x9,.Lheap_invalid
  cmp x9,#.Lheap_block_count
  b.hi .Lheap_invalid
  lsr x10,x0,#7
  cbz x10,.Lheap_invalid
  adrp x11,.Lheap_base
  add x11,x11,:lo12:.Lheap_base
  ldr x11,[x11]
  cbz x11,.Lheap_invalid
  // Compiler supplies only a private aligned frame snapshot. Also fail
  // closed on overlap with the entire logical heap or wrapped buffer end.
  adds x12,x1,x2,lsl #3
  b.cs .Lheap_invalid
  mov x13,#.Lheap_bytes
  adds x13,x11,x13
  b.cs .Lheap_invalid
  cmp x12,x11
  b.ls .Lheap_access_disjoint
  cmp x1,x13
  b.lo .Lheap_invalid
.Lheap_access_disjoint:
  sub x9,x9,#1
  add x11,x11,x9,lsl #10
  ldp x12,x13,[x11]
  cmp x10,x12
  b.ne .Lheap_invalid
  cmp x2,x13
  b.ne .Lheap_invalid
  add x14,x11,#16
  cbnz x8,.Lheap_replace_zero
.Lheap_peek_copy:
  ldr x15,[x14],#8
  str x15,[x1],#8
  subs x2,x2,#1
  b.ne .Lheap_peek_copy
  ret
.Lheap_replace_zero:
  mov x15,#64
.Lheap_replace_zero_loop:
  str xzr,[x14],#8
  subs x15,x15,#1
  b.ne .Lheap_replace_zero_loop
  add x14,x11,#16
.Lheap_replace_copy:
  ldr x15,[x1],#8
  str x15,[x14],#8
  subs x2,x2,#1
  b.ne .Lheap_replace_copy
  ret
