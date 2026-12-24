// Fixed graph cell: generation, occupied, mark, payload, left, right,
// reserved zero qwords. Internal ABI x0 handle/root, x1 value/second root;
// x9..x17 volatile, x19..x28 preserved. All actual call frames aligned 16.
.Lgc_root_addr:
  cmp x0,#64
  b.hs .Lgc_invalid
  adrp x9,.Lgc_roots
  add x9,x9,:lo12:.Lgc_roots
  add x0,x9,x0,lsl #3
  ret
// x0 handle -> checked cell address. No address computation before index
// and generation/nonzero checks. The static base is startup validated.
.Lgc_lookup:
  and x9,x0,#2047
  cbz x9,.Lgc_invalid
  cmp x9,#.Lgc_count
  b.hi .Lgc_invalid
  lsr x10,x0,#11
  cbz x10,.Lgc_invalid
  sub x9,x9,#1
  adrp x11,.Lgc_base
  add x11,x11,:lo12:.Lgc_base
  ldr x11,[x11]
  add x9,x11,x9,lsl #6
  ldp x11,x12,[x9]
  cmp x10,x11
  b.ne .Lgc_invalid
  cmp x12,#1
  b.ne .Lgc_invalid
  mov x0,x9
  ret
.Lgc_root_handle:
  stp x19,x30,[sp,#-16]!
  bl .Lgc_root_addr
  ldr x19,[x0]
  mov x0,x19
  bl .Lgc_lookup
  mov x0,x19
  ldp x19,x30,[sp],#16
  ret
.Lgc_root_block:
  stp x29,x30,[sp,#-16]!
  bl .Lgc_root_handle
  ldp x29,x30,[sp],#16
  b .Lgc_lookup
.Lgc_clear:
  stp x29,x30,[sp,#-16]!
  bl .Lgc_root_addr
  str xzr,[x0]
  ldp x29,x30,[sp],#16
  ret
.Lgc_alias:
  stp x19,x30,[sp,#-16]!
  stp x20,xzr,[sp,#-16]!
  mov x19,x0
  mov x0,x1
  bl .Lgc_root_handle
  mov x20,x0
  mov x0,x19
  bl .Lgc_root_addr
  str x20,[x0]
  ldp x20,xzr,[sp],#16
  ldp x19,x30,[sp],#16
  ret
.Lgc_left:
  mov x2,#32
  b .Lgc_child
.Lgc_right:
  mov x2,#40
.Lgc_child:
  stp x19,x30,[sp,#-16]!
  stp x20,x21,[sp,#-16]!
  mov x19,x0
  mov x20,x2
  mov x0,x1
  bl .Lgc_root_block
  ldr x21,[x0,x20]
  mov x0,x21
  bl .Lgc_lookup
  mov x0,x19
  bl .Lgc_root_addr
  str x21,[x0]
  ldp x20,x21,[sp],#16
  ldp x19,x30,[sp],#16
  ret
.Lgc_setLeft:
  mov x2,#32
  b .Lgc_set_edge
.Lgc_setRight:
  mov x2,#40
.Lgc_set_edge:
  stp x19,x30,[sp,#-16]!
  stp x20,x21,[sp,#-16]!
  mov x19,x0
  mov x20,x2
  mov x0,x1
  bl .Lgc_root_handle
  mov x21,x0
  mov x0,x19
  bl .Lgc_root_block
  str x21,[x0,x20]
  ldp x20,x21,[sp],#16
  ldp x19,x30,[sp],#16
  ret
.Lgc_clearLeft:
  mov x2,#32
  b .Lgc_clear_edge
.Lgc_clearRight:
  mov x2,#40
.Lgc_clear_edge:
  stp x19,x30,[sp,#-16]!
  mov x19,x2
  bl .Lgc_root_block
  str xzr,[x0,x19]
  ldp x19,x30,[sp],#16
  ret
.Lgc_value:
  stp x29,x30,[sp,#-16]!
  bl .Lgc_root_block
  ldr x0,[x0,#24]
  ldp x29,x30,[sp],#16
  ret
.Lgc_hasLeft:
  mov x2,#32
  b .Lgc_has_edge
.Lgc_hasRight:
  mov x2,#40
.Lgc_has_edge:
  stp x19,x30,[sp,#-16]!
  mov x19,x2
  bl .Lgc_root_block
  ldr x0,[x0,x19]
  cbz x0,.Lgc_has_done
  bl .Lgc_lookup
  mov x0,#1
.Lgc_has_done:
  ldp x19,x30,[sp],#16
  ret

// Allocate at most two scans, retaining old destination through pressure
// collection. Retire saturated generations permanently, never wrap.
.Lgc_create:
  stp x19,x30,[sp,#-16]!
  stp x20,x21,[sp,#-16]!
  mov x19,x0
  mov x20,x1
  bl .Lgc_root_addr
  mov x19,x0
  mov x21,xzr
.Lgc_scan_start:
  mov x9,xzr
  adrp x10,.Lgc_base
  add x10,x10,:lo12:.Lgc_base
  ldr x10,[x10]
.Lgc_scan:
  cmp x9,#.Lgc_count
  b.hs .Lgc_pressure
  ldp x11,x12,[x10]
  // 53-bit maximum valid generation.
  mov x13,#0x1fffffffffffff
  cmp x11,x13
  b.hi .Lgc_invalid
  cbz x12,.Lgc_free_candidate
  cmp x12,#1
  b.ne .Lgc_invalid
  cbz x11,.Lgc_invalid
  b .Lgc_scan_next
.Lgc_free_candidate:
  cmp x11,x13
  b.eq .Lgc_scan_next
  add x11,x11,#1
  mov x12,#1
  stp x11,x12,[x10]
  stp xzr,x20,[x10,#16]
  stp xzr,xzr,[x10,#32]
  stp xzr,xzr,[x10,#48]
  add x9,x9,#1
  lsl x11,x11,#11
  orr x11,x11,x9
  str x11,[x19]
  ldp x20,x21,[sp],#16
  ldp x19,x30,[sp],#16
  ret
.Lgc_scan_next:
  add x9,x9,#1
  add x10,x10,#64
  b .Lgc_scan
.Lgc_pressure:
  cbnz x21,.Lgc_exhausted
  mov x21,#1
  bl .Lgc_collect
  b .Lgc_scan_start

// Mark a nonzero handle after full validation, return 1 only newly marked.
.Lgc_mark:
  cbz x0,.Lgc_mark_no
  stp x29,x30,[sp,#-16]!
  bl .Lgc_lookup
  ldr x9,[x0,#16]
  cbz x9,.Lgc_mark_new
  cmp x9,#1
  b.ne .Lgc_invalid
  mov x0,xzr
  ldp x29,x30,[sp],#16
  ret
.Lgc_mark_new:
  mov x9,#1
  str x9,[x0,#16]
  mov x0,#1
  ldp x29,x30,[sp],#16
  ret
.Lgc_mark_no:
  mov x0,xzr
  ret

.Lgc_collect:
  stp x19,x30,[sp,#-16]!
  stp x20,x21,[sp,#-16]!
  stp x22,x23,[sp,#-16]!
  adrp x22,.Lgc_base
  add x22,x22,:lo12:.Lgc_base
  ldr x22,[x22]
  // Stable entry invariant: no marks from previous collection, every
  // occupied node has nonzero canonical generation, unused reserved words
  // remain zero. Fail closed on malformed internal state before tracing.
  mov x19,xzr
  mov x20,x22
.Lgc_check:
  cmp x19,#.Lgc_count
  b.hs .Lgc_seed_start
  ldp x9,x10,[x20]
  mov x11,#0x1fffffffffffff
  cmp x9,x11
  b.hi .Lgc_invalid
  cmp x10,#1
  b.hi .Lgc_invalid
  cbz x10,.Lgc_check_mark
  cbz x9,.Lgc_invalid
.Lgc_check_mark:
  ldr x11,[x20,#16]
  cbnz x11,.Lgc_invalid
  ldp x11,x12,[x20,#48]
  orr x11,x11,x12
  cbnz x11,.Lgc_invalid
  add x20,x20,#64
  add x19,x19,#1
  b .Lgc_check
.Lgc_seed_start:
  mov x19,xzr
  adrp x20,.Lgc_roots
  add x20,x20,:lo12:.Lgc_roots
.Lgc_seed:
  cmp x19,#64
  b.hs .Lgc_pass_budget
  ldr x0,[x20,x19,lsl #3]
  bl .Lgc_mark
  add x19,x19,#1
  b .Lgc_seed
// At most N+1 passes: each continuing pass marks at least one unmarked
// reachable node. Explicit budget prevents even corrupt endless progress.
.Lgc_pass_budget:
  mov x23,#.Lgc_count
  add x23,x23,#1
.Lgc_pass_start:
  cbz x23,.Lgc_invalid
  sub x23,x23,#1
  mov x19,xzr
  mov x21,xzr
  mov x20,x22
.Lgc_pass:
  cmp x19,#.Lgc_count
  b.hs .Lgc_pass_end
  ldr x9,[x20,#8]
  cbz x9,.Lgc_pass_next
  cmp x9,#1
  b.ne .Lgc_invalid
  ldr x9,[x20,#16]
  cbz x9,.Lgc_pass_next
  cmp x9,#1
  b.ne .Lgc_invalid
  ldr x0,[x20,#32]
  bl .Lgc_mark
  orr x21,x21,x0
  ldr x0,[x20,#40]
  bl .Lgc_mark
  orr x21,x21,x0
.Lgc_pass_next:
  add x19,x19,#1
  add x20,x20,#64
  b .Lgc_pass
.Lgc_pass_end:
  cbnz x21,.Lgc_pass_start
  mov x19,xzr
  mov x20,x22
.Lgc_sweep:
  cmp x19,#.Lgc_count
  b.hs .Lgc_done
  ldr x9,[x20,#8]
  cbz x9,.Lgc_sweep_next
  ldr x9,[x20,#16]
  cmp x9,#1
  b.eq .Lgc_survivor
  cbnz x9,.Lgc_invalid
  // Clear payload, edges and reserved fields before marking vacant.
  stp xzr,xzr,[x20,#16]
  stp xzr,xzr,[x20,#32]
  stp xzr,xzr,[x20,#48]
  str xzr,[x20,#8]
  b .Lgc_sweep_next
.Lgc_survivor:
  str xzr,[x20,#16]
.Lgc_sweep_next:
  add x19,x19,#1
  add x20,x20,#64
  b .Lgc_sweep
.Lgc_done:
  ldp x22,x23,[sp],#16
  ldp x20,x21,[sp],#16
  ldp x19,x30,[sp],#16
  ret
.Lgc_invalid:
  mov x0,#99
  b .Lexit
.Lgc_exhausted:
  mov x0,#100
  b .Lexit
