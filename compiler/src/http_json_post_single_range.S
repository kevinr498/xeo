  cmp eax,11
  jb .Lhttp_bad
  cmp eax,30
  ja .Lhttp_bad
