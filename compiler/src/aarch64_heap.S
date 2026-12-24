// A bounded private heap, not a general allocator. All addresses returned to
// the language are opaque generations+indices. x0..x17 are caller-saved.
// Blocks: generation @0, occupied qwords @8, 64 payload qwords @16.
.Lheap_allocate:
  cbz x0,.Lheap_invalid
  tst x0,#7
  b.ne .Lheap_invalid
  cmp x1,#1
  b.lo .Lheap_invalid
  cmp x1,#64
  b.hi .Lheap_invalid
  mov x9,x0
  mov x10,x1
  adrp x11,.Lheap_base
  add x11,x11,:lo12:.Lheap_base
  ldr x11,[x11]
  cbz x11,.Lheap_invalid
  mov x12,xzr
  mov x13,#0x1ffffffffffffff
.Lheap_scan:
  cmp x12,#.Lheap_block_count
  b.hs .Lheap_exhausted
  ldp x14,x15,[x11]
  cmp x14,x13
  b.hi .Lheap_invalid
  cmp x15,#64
  b.hi .Lheap_invalid
  cbnz x15,.Lheap_occupied
  cmp x14,x13
  b.eq .Lheap_next
  add x14,x14,#1
  stp x14,x10,[x11]
  lsl x0,x14,#7
  add x12,x12,#1
  orr x0,x0,x12
  add x16,x11,#16
  mov x17,#64
.Lheap_zero_allocate:
  str xzr,[x16],#8
  subs x17,x17,#1
  b.ne .Lheap_zero_allocate
  add x16,x11,#16
.Lheap_copy_allocate:
  ldr x17,[x9],#8
  str x17,[x16],#8
  subs x10,x10,#1
  b.ne .Lheap_copy_allocate
  ret
.Lheap_occupied:
  cbz x14,.Lheap_invalid
.Lheap_next:
  add x12,x12,#1
  add x11,x11,#1024
  b .Lheap_scan
.Lheap_release:
  mov x1,xzr
  mov x2,xzr
.Lheap_consume:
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
  sub x9,x9,#1
  add x11,x11,x9,lsl #10
  ldp x12,x13,[x11]
  cmp x10,x12
  b.ne .Lheap_invalid
  cmp x13,#1
  b.lo .Lheap_invalid
  cmp x13,#64
  b.hi .Lheap_invalid
  cbnz x1,.Lheap_copy_consume
  cbnz x2,.Lheap_invalid
  b .Lheap_clear_consume
.Lheap_copy_consume:
  tst x1,#7
  b.ne .Lheap_invalid
  cmp x2,x13
  b.ne .Lheap_invalid
  add x14,x11,#16
.Lheap_copy_loop:
  ldr x15,[x14],#8
  str x15,[x1],#8
  subs x2,x2,#1
  b.ne .Lheap_copy_loop
.Lheap_clear_consume:
  add x14,x11,#16
  mov x15,#64
.Lheap_zero_release:
  str xzr,[x14],#8
  subs x15,x15,#1
  b.ne .Lheap_zero_release
  str xzr,[x11,#8]
  ret
.Lheap_invalid:
  mov x0,#97
  b .Lexit
.Lheap_exhausted:
  mov x0,#98
  b .Lexit
