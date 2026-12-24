// Local affine fixed-capacity scalar vector. Existing heap block contains
// generation @0, occupied words @8, marker|repr @16, length @24,
// capacity @32, then 1..61 scalar elements @40. No vector address escapes.
// Private leaf ABI: x0 handle, x1 first operand, x2 second, x3 descriptor.
// Entry sets x8 operation. All registers caller-saved; no nested BL.
.Lheap_vec_len:
  mov x8,#0
  b .Lheap_vec_validate
.Lheap_vec_capacity:
  mov x8,#1
  b .Lheap_vec_validate
.Lheap_vec_at:
  mov x8,#2
  b .Lheap_vec_validate
.Lheap_vec_push:
  mov x8,#3
  b .Lheap_vec_validate
.Lheap_vec_set:
  mov x8,#4
  b .Lheap_vec_validate
.Lheap_vec_pop:
  mov x8,#5
.Lheap_vec_validate:
  cmp x3,#255
  b.hi .Lheap_invalid
  cmp x3,#1
  b.eq .Lheap_vec_descriptor_ok
  and x4,x3,#127
  cmp x4,#8
  b.eq .Lheap_vec_descriptor_ok
  cmp x4,#16
  b.eq .Lheap_vec_descriptor_ok
  cmp x4,#32
  b.eq .Lheap_vec_descriptor_ok
  cmp x4,#64
  b.ne .Lheap_invalid
.Lheap_vec_descriptor_ok:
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
  ldr x14,[x11,#32]
  cmp x14,#1
  b.lo .Lheap_invalid
  cmp x14,#61
  b.hi .Lheap_invalid
  add x16,x14,#3
  cmp x13,x16
  b.ne .Lheap_invalid
  ldr x15,[x11,#24]
  cmp x15,x14
  b.hi .Lheap_invalid
  movz x16,#0x4543,lsl #16
  movk x16,#0x4f56,lsl #32
  movk x16,#0x5845,lsl #48
  orr x16,x16,x3
  ldr x17,[x11,#16]
  cmp x17,x16
  b.ne .Lheap_invalid
  // Every addressing branch first checks the full unsigned index or length.
  cbz x8,.Lheap_vec_read_len
  cmp x8,#1
  b.eq .Lheap_vec_read_capacity
  cmp x8,#2
  b.eq .Lheap_vec_indexed
  cmp x8,#4
  b.eq .Lheap_vec_indexed
  cmp x8,#3
  b.eq .Lheap_vec_prepare_push
  cmp x8,#5
  b.ne .Lheap_invalid
  cbz x15,.Lheap_vec_bounds
  sub x15,x15,#1
  add x17,x11,#40
  add x17,x17,x15,lsl #3
  ldr x4,[x17]
  b .Lheap_vec_scalar
.Lheap_vec_read_len:
  mov x0,x15
  ret
.Lheap_vec_read_capacity:
  mov x0,x14
  ret
.Lheap_vec_indexed:
  cmp x1,x15
  b.hs .Lheap_vec_bounds
  add x17,x11,#40
  add x17,x17,x1,lsl #3
  cmp x8,#4
  b.eq .Lheap_vec_prepare_set
  ldr x4,[x17]
  b .Lheap_vec_scalar
.Lheap_vec_prepare_set:
  mov x4,x2
  b .Lheap_vec_scalar
.Lheap_vec_prepare_push:
  cmp x15,x14
  b.hs .Lheap_vec_bounds
  add x17,x11,#40
  add x17,x17,x15,lsl #3
  mov x4,x1
.Lheap_vec_scalar:
  cmp x3,#1
  b.eq .Lheap_vec_bool
  and x5,x3,#127
  cmp x5,#64
  b.eq .Lheap_vec_scalar_ok
  mov x6,#64
  sub x5,x6,x5
  lslv x6,x4,x5
  tbnz x3,#7,.Lheap_vec_signed
  lsrv x6,x6,x5
  b .Lheap_vec_scalar_compare
.Lheap_vec_signed:
  asrv x6,x6,x5
.Lheap_vec_scalar_compare:
  cmp x6,x4
  b.ne .Lheap_invalid
  b .Lheap_vec_scalar_ok
.Lheap_vec_bool:
  cmp x4,#1
  b.hi .Lheap_invalid
.Lheap_vec_scalar_ok:
  cmp x8,#2
  b.eq .Lheap_vec_scalar_return
  cmp x8,#3
  b.eq .Lheap_vec_commit_push
  cmp x8,#4
  b.eq .Lheap_vec_commit_set
  // Pop: scalar was validated before either write. Clear element then
  // publish reduced length while preserving original handle/header.
  str xzr,[x17]
  str x15,[x11,#24]
.Lheap_vec_scalar_return:
  mov x0,x4
  ret
.Lheap_vec_commit_push:
  str x4,[x17]
  add x15,x15,#1
  str x15,[x11,#24]
  mov x0,xzr
  ret
.Lheap_vec_commit_set:
  str x4,[x17]
  mov x0,xzr
  ret
.Lheap_vec_bounds:
  mov x0,#101
  b .Lexit
