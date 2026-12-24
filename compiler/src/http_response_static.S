  # Send fixed response via scratch buffer, advancing only by actual sent bytes.
  # Literal total <=2048; asset uses bounded 2048-byte chunks.
  .if .Lhttp_site
  mov r12, QWORD PTR [rip + .Lselected_response]
  mov r13, QWORD PTR [rip + .Lselected_length]
  test r12, r12
  jz .Lhttp_bad
  test r13, r13
  jz .Lhttp_bad
  .else
  lea r12, [rip + .Lpayload]
  mov r13d, OFFSET FLAT:.Lresponse_len
  .endif
  .if .Lhttp_asset
  mov r14d, 32
  .else
  mov r14d, 16
  .endif
