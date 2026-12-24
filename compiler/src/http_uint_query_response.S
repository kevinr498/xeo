  # Strict shared header parser completed; validate exact canonical UInt64
  # before entering the sealed ordinary native function.
  lea rsi,[rip+.Lrequest+18]
  mov r8,QWORD PTR [rip+.Luint_input_length]
