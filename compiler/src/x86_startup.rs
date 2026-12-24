//! Trusted Linux-x86_64 prefilter bootstrap fragment shared by every native
//! emitter. Query only; no change to personality and no postfilter permission.
//! An inherited READ_IMPLIES_EXEC personality can change mapping semantics.
//! Fail closed before Xeo code, listener socket/bind or broker request dispatch.
pub(crate) const PERSONALITY_GUARD: &str =
    "  mov eax, 135\n  mov edi, -1\n  syscall\n  test rax, rax\n  js .Lstartup_fail\n  test eax, 0x0400000\n  jnz .Lstartup_fail\n";
