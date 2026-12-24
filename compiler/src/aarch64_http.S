.Llistener_sealed:
  .if .Lhttp_many
  adrp x9,.Lhttp_remaining
  add x9,x9,:lo12:.Lhttp_remaining
  mov w10,#.Lhttp_budget
  str w10,[x9]
  str wzr,[x9,#4]
.Lhttp_accept_next:
  // Reset poll record and mutable timespec before each new accept.
  adrp x9,.Llistener_state
  add x9,x9,:lo12:.Llistener_state
  mov w10,#3
  str w10,[x9]
  mov w10,#1
  strh w10,[x9,#4]
  strh wzr,[x9,#6]
  mov x10,#5
  str x10,[x9,#8]
  str xzr,[x9,#16]
  .endif
  // One 5-second poll per accepted connection opportunity.
  adrp x0, .Llistener_state
  add x0, x0, :lo12:.Llistener_state
  mov x1, #1
  add x2, x0, #8
  mov x3, xzr
  mov x4, xzr
  mov x8, #73
  svc #0
  cmp x0, #1
  b.ne .Lwait_fail
  adrp x9, .Llistener_state
  add x9, x9, :lo12:.Llistener_state
  ldrh w10, [x9, #6]
  tbz w10, #0, .Lwait_fail
  mov x0, #3
  mov x1, xzr
  mov x2, xzr
  movz x3, #0x0800
  movk x3, #8, lsl #16
  mov x8, #242
  svc #0
  cmp x0, #4
  b.ne .Lwait_fail
  adrp x19, .Lhttp_request
  add x19, x19, :lo12:.Lhttp_request
  mov x20, xzr
  mov x21, #16
.Lhttp_read:
  cbz x21, .Lhttp_read_fail
  sub x21, x21, #1
  mov x0, #1
  bl .Lhttp_poll
  cbz x0, .Lhttp_read_fail
  mov x0, #4
  adrp x1, .Lhttp_recv
  add x1, x1, :lo12:.Lhttp_recv
  mov x2, #512
  mov x3, xzr
  mov x4, xzr
  mov x5, xzr
  mov x8, #207
  svc #0
  cmn x0, #11
  b.eq .Lhttp_read
  cmn x0, #4
  b.eq .Lhttp_read
  cmp x0, #0
  b.le .Lhttp_bad
  cmp x0, #512
  b.hi .Lhttp_bad
  add x9, x20, x0
  cmp x9, #4096
  b.hi .Lhttp_bad
  adrp x10, .Lhttp_recv
  add x10, x10, :lo12:.Lhttp_recv
  add x11, x19, x20
  mov x12, x0
.Lhttp_copy_read:
  ldrb w13, [x10], #1
  strb w13, [x11], #1
  subs x12, x12, #1
  b.ne .Lhttp_copy_read
  mov x20, x9
  cmp x20, #4
  b.lo .Lhttp_read
  sub x9, x20, #4
  mov x10, xzr
.Lhttp_find_end:
  add x11, x19, x10
  ldrb w12, [x11]
  cmp w12, #13
  b.ne .Lhttp_end_next
  ldrb w12, [x11, #1]
  cmp w12, #10
  b.ne .Lhttp_end_next
  ldrb w12, [x11, #2]
  cmp w12, #13
  b.ne .Lhttp_end_next
  ldrb w12, [x11, #3]
  cmp w12, #10
  b.eq .Lhttp_found_end
.Lhttp_end_next:
  add x10, x10, #1
  cmp x10, x9
  b.ls .Lhttp_find_end
  cmp x20, #4096
  b.lo .Lhttp_read
  b .Lhttp_bad
.Lhttp_found_end:
  cmp x10, x9
  b.ne .Lhttp_bad
  cmp x20, #18
  b.lo .Lhttp_bad
  .if .Lhttp_site
  adrp x26,.Lpayload
  add x26,x26,:lo12:.Lpayload
  mov x27,#3
.Lsite_route_try:
  ldr x24,[x26,#8]
  add x9,x24,#2
  cmp x20,x9
  b.lo .Lsite_route_next
  mov x0,x19
  ldr x1,[x26]
  mov x2,x24
  bl .Lhttp_equal
  cbz x0,.Lsite_route_next
  adrp x9,.Lhttp_selected
  add x9,x9,:lo12:.Lhttp_selected
  ldp x10,x11,[x26,#16]
  stp x10,x11,[x9]
  add x21,x19,x24
  b .Lsite_route_found
.Lsite_route_next:
  add x26,x26,#32
  subs x27,x27,#1
  b.ne .Lsite_route_try
  b .Lhttp_bad
.Lsite_route_found:
  .else
  mov x0, x19
  adrp x1, .Lhttp_request_line
  add x1, x1, :lo12:.Lhttp_request_line
  mov x2, #16
  bl .Lhttp_equal
  cbz x0, .Lhttp_bad
  add x21, x19, #16
  .endif
  add x20, x19, x20
  mov x23, xzr
.Lhttp_header:
  add x9, x21, #2
  cmp x9, x20
  b.hi .Lhttp_bad
  ldrb w10, [x21]
  cmp w10, #13
  b.ne .Lhttp_name_begin
  ldrb w10, [x21,#1]
  cmp w10,#10
  b.eq .Lhttp_headers_done
  b .Lhttp_bad
.Lhttp_name_begin:
  mov x25,x21
  mov x22,x21
.Lhttp_name:
  cmp x22,x20
  b.hs .Lhttp_bad
  ldrb w9,[x22]
  cmp w9,#58
  b.eq .Lhttp_name_done
  cmp w9,#65
  b.lo .Lhttp_name_dash
  cmp w9,#90
  b.hi .Lhttp_name_lower
  orr w9,w9,#32
  strb w9,[x22]
.Lhttp_name_lower:
  cmp w9,#97
  b.lo .Lhttp_name_dash
  cmp w9,#122
  b.ls .Lhttp_name_next
.Lhttp_name_dash:
  cmp w9,#45
  b.ne .Lhttp_bad
.Lhttp_name_next:
  add x22,x22,#1
  b .Lhttp_name
.Lhttp_name_done:
  sub x9,x22,x25
  cmp x9,#4
  b.eq .Lhttp_name_host
  cmp x9,#10
  b.eq .Lhttp_name_ten
  cmp x9,#6
  b.eq .Lhttp_name_accept
  b .Lhttp_bad
.Lhttp_name_host:
  mov x0,x25
  adrp x1,.Lhttp_host_name
  add x1,x1,:lo12:.Lhttp_host_name
  mov x2,#4
  bl .Lhttp_equal
  cbz x0,.Lhttp_bad
  mov x24,#1
  b .Lhttp_value_start
.Lhttp_name_ten:
  mov x0,x25
  adrp x1,.Lhttp_user_agent
  add x1,x1,:lo12:.Lhttp_user_agent
  mov x2,#10
  bl .Lhttp_equal
  cbnz x0,.Lhttp_name_ua_ok
  mov x0,x25
  adrp x1,.Lhttp_connection
  add x1,x1,:lo12:.Lhttp_connection
  mov x2,#10
  bl .Lhttp_equal
  cbz x0,.Lhttp_bad
  mov x24,#8
  b .Lhttp_value_start
.Lhttp_name_ua_ok:
  mov x24,#2
  b .Lhttp_value_start
.Lhttp_name_accept:
  mov x0,x25
  adrp x1,.Lhttp_accept_name
  add x1,x1,:lo12:.Lhttp_accept_name
  mov x2,#6
  bl .Lhttp_equal
  cbz x0,.Lhttp_bad
  mov x24,#4
.Lhttp_value_start:
  tst x23,x24
  b.ne .Lhttp_bad
  orr x23,x23,x24
  add x22,x22,#1
.Lhttp_skip_space:
  cmp x22,x20
  b.hs .Lhttp_bad
  ldrb w9,[x22]
  cmp w9,#32
  b.ne .Lhttp_value_begin
  add x22,x22,#1
  b .Lhttp_skip_space
.Lhttp_value_begin:
  mov x25,x22
.Lhttp_value_scan:
  add x9,x22,#2
  cmp x9,x20
  b.hi .Lhttp_bad
  ldrb w10,[x22]
  cmp w10,#13
  b.eq .Lhttp_value_end
  cmp w10,#32
  b.lo .Lhttp_bad
  cmp w10,#126
  b.hi .Lhttp_bad
  add x22,x22,#1
  b .Lhttp_value_scan
.Lhttp_value_end:
  ldrb w10,[x22,#1]
  cmp w10,#10
  b.ne .Lhttp_bad
  cmp x22,x25
  b.eq .Lhttp_bad
  ldrb w10,[x22,#-1]
  cmp w10,#32
  b.eq .Lhttp_bad
  add x21,x22,#2
  cmp x24,#8
  b.eq .Lhttp_connection_value
  cmp x24,#1
  b.ne .Lhttp_header
  sub x24,x22,x25
  adrp x26,.Lhttp_host_table
  add x26,x26,:lo12:.Lhttp_host_table
  mov x27,#4
.Lhttp_host_try:
  ldr x9,[x26]
  cmp x9,x24
  b.ne .Lhttp_host_next
  mov x0,x25
  add x1,x26,#8
  mov x2,x24
  bl .Lhttp_equal
  cbnz x0,.Lhttp_header
.Lhttp_host_next:
  add x26,x26,#24
  subs x27,x27,#1
  b.ne .Lhttp_host_try
  b .Lhttp_bad
.Lhttp_connection_value:
  sub x9,x22,x25
  cmp x9,#5
  b.ne .Lhttp_bad
  mov x0,x25
  adrp x1,.Lhttp_close
  add x1,x1,:lo12:.Lhttp_close
  mov x2,#5
.Lhttp_close_loop:
  ldrb w3,[x0],#1
  orr w3,w3,#32
  ldrb w4,[x1],#1
  cmp w3,w4
  b.ne .Lhttp_bad
  subs x2,x2,#1
  b.ne .Lhttp_close_loop
  b .Lhttp_header
.Lhttp_headers_done:
  cmp x9,x20
  b.ne .Lhttp_bad
  tbz x23,#0,.Lhttp_bad
  .if .Lhttp_site
  adrp x9,.Lhttp_selected
  add x9,x9,:lo12:.Lhttp_selected
  ldp x19,x20,[x9]
  cbz x19,.Lhttp_bad
  cbz x20,.Lhttp_bad
  .else
  adrp x19,.Lpayload
  add x19,x19,:lo12:.Lpayload
  mov x20,#.Lhttp_response_len
  .endif
  .if .Lhttp_asset
  mov x21,#32
  .else
  mov x21,#16
  .endif
.Lhttp_send:
  cbz x20,.Lhttp_success
  cbz x21,.Lsend_fail
  sub x21,x21,#1
  mov x0,#4
  bl .Lhttp_poll
  cbz x0,.Lsend_fail
  .if .Lhttp_asset
  mov x28,#2048
  cmp x20,x28
  csel x28,x20,x28,ls
  .else
  cmp x20,#2048
  b.hi .Lsend_fail
  .endif
  mov x9,x19
  adrp x10,.Lhttp_send_chunk
  add x10,x10,:lo12:.Lhttp_send_chunk
  .if .Lhttp_asset
  mov x11,x28
  .else
  mov x11,x20
  .endif
.Lhttp_copy_send:
  ldrb w12,[x9],#1
  strb w12,[x10],#1
  subs x11,x11,#1
  b.ne .Lhttp_copy_send
  mov x0,#4
  adrp x1,.Lhttp_send_chunk
  add x1,x1,:lo12:.Lhttp_send_chunk
  .if .Lhttp_asset
  mov x2,x28
  .else
  mov x2,x20
  .endif
  mov x3,#0x4000
  mov x4,xzr
  mov x5,xzr
  mov x8,#206
  svc #0
  cmn x0,#11
  b.eq .Lhttp_send
  cmn x0,#4
  b.eq .Lhttp_send
  cmp x0,#0
  b.le .Lsend_fail
  .if .Lhttp_asset
  cmp x0,x28
  .else
  cmp x0,x20
  .endif
  b.hi .Lsend_fail
  add x19,x19,x0
  sub x20,x20,x0
  b .Lhttp_send
.Lhttp_success:
  mov x0,xzr
  .if .Lhttp_many
  b .Lhttp_connection_done
  .else
  b .Lexit
  .endif
.Lhttp_bad:
  mov x0,#76
  .if .Lhttp_many
  b .Lhttp_connection_done
  .else
  b .Lexit
  .endif
.Lstartup_fail:
  mov x0,#125
  b .Lexit
.Lwait_fail:
  mov x0,#75
  b .Lexit
.Lsend_fail:
  mov x0,#74
  .if .Lhttp_many
  b .Lhttp_connection_done
.Lhttp_read_fail:
  mov x0,#75
.Lhttp_connection_done:
  // The first nonzero accepted-client outcome is preserved, including
  // through later successful clients. A failed accept is not counted.
  cbz w0,.Lhttp_close_peer
  adrp x9,.Lhttp_first_failure
  add x9,x9,:lo12:.Lhttp_first_failure
  ldr w10,[x9]
  cbnz w10,.Lhttp_close_peer
  str w0,[x9]
.Lhttp_close_peer:
  mov x0,#4
  mov x8,#57
  svc #0
  cbnz x0,.Lhttp_close_fail
  adrp x9,.Lhttp_remaining
  add x9,x9,:lo12:.Lhttp_remaining
  ldr w10,[x9]
  cbz w10,.Lhttp_close_fail
  cmp w10,#.Lhttp_budget
  b.hi .Lhttp_close_fail
  sub w10,w10,#1
  str w10,[x9]
  cbz w10,.Lhttp_service_done
  // Exactly the request, receive and send regions, never the counters.
  adrp x9,.Lhttp_request
  add x9,x9,:lo12:.Lhttp_request
  .if .Lhttp_site
  mov x10,#834
  .else
  mov x10,#832
  .endif
.Lhttp_clear_client:
  str xzr,[x9],#8
  subs x10,x10,#1
  b.ne .Lhttp_clear_client
  mov x19,xzr
  mov x20,xzr
  mov x21,xzr
  mov x22,xzr
  mov x23,xzr
  mov x24,xzr
  mov x25,xzr
  mov x26,xzr
  mov x27,xzr
  mov x28,xzr
  b .Lhttp_accept_next
.Lhttp_service_done:
  adrp x9,.Lhttp_first_failure
  add x9,x9,:lo12:.Lhttp_first_failure
  ldr w0,[x9]
  b .Lexit
.Lhttp_close_fail:
  mov x0,#77
  b .Lexit
  .else
  .set .Lhttp_read_fail,.Lwait_fail
  .endif
.Lexit:
  mov x8,#93
  svc #0
  brk #0

// Fixed-size equality. Callers prove both ranges before calling.
.Lhttp_equal:
  cbz x2,.Lhttp_equal_yes
.Lhttp_equal_loop:
  ldrb w3,[x0],#1
  ldrb w4,[x1],#1
  cmp w3,w4
  b.ne .Lhttp_equal_no
  subs x2,x2,#1
  b.ne .Lhttp_equal_loop
.Lhttp_equal_yes:
  mov x0,#1
  ret
.Lhttp_equal_no:
  mov x0,xzr
  ret

// x0=desired POLLIN/POLLOUT. Reinitialize all mutable poll and timeout
// fields before each bounded attempt (raw ppoll can update timespec).
.Lhttp_poll:
  mov x15,x0
  adrp x9,.Llistener_state
  add x9,x9,:lo12:.Llistener_state
  mov w10,#4
  str w10,[x9]
  strh w15,[x9,#4]
  strh wzr,[x9,#6]
  str xzr,[x9,#8]
  movz x10,#0x6500
  movk x10,#0x1dcd,lsl #16
  str x10,[x9,#16]
  mov x0,x9
  mov x1,#1
  add x2,x9,#8
  mov x3,xzr
  mov x4,xzr
  mov x8,#73
  svc #0
  cmp x0,#1
  b.ne .Lhttp_poll_no
  adrp x9,.Llistener_state
  add x9,x9,:lo12:.Llistener_state
  ldrh w10,[x9,#6]
  tst w10,w15
  cset x0,ne
  ret
.Lhttp_poll_no:
  mov x0,xzr
  ret
