//! Test-only harness for REAL Linux AArch64 kernel behavior. These tests are
//! explicitly ignored off ARM64; they cannot pass via a cross assembler or
//! emulator. No language-level assembly escape hatch is introduced.
use std::{
    fs,
    os::unix::process::ExitStatusExt,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use xeo_compiler::{aarch64, check};
static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "xeo-arm64-native-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn real_kernel() {
    assert!(
        cfg!(all(
            target_os = "linux",
            target_arch = "aarch64",
            target_endian = "little"
        )),
        "requires native little-endian Linux AArch64"
    );
    let cpu = fs::read_to_string("/proc/cpuinfo").unwrap();
    assert!(
        !cpu.contains("GenuineIntel")
            && !cpu.contains("AuthenticAMD")
            && (cpu.contains("CPU architecture") || cpu.contains("Features")),
        "real kernel CPU evidence not AArch64"
    );
}
fn run_asm(assembly: &str) -> Output {
    real_kernel();
    let temp = Temp::new();
    let s = temp.0.join("probe.s");
    let o = temp.0.join("probe.o");
    let exe = temp.0.join("probe");
    fs::write(&s, assembly).unwrap();
    for res in [
        Command::new("as")
            .arg("-o")
            .arg(&o)
            .arg(&s)
            .output()
            .unwrap(),
        Command::new("ld")
            .args([
                "-m",
                "aarch64linux",
                "--build-id=none",
                "-static",
                "-z",
                "noexecstack",
                "-o",
            ])
            .arg(&exe)
            .arg(&o)
            .output()
            .unwrap(),
    ] {
        assert!(
            res.status.success(),
            "{}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    Command::new(exe).output().unwrap()
}
fn generate(src: &str) -> String {
    aarch64::generate(&check(src).unwrap()).unwrap()
}
fn inject(stdout: bool, code: &str) -> Output {
    let a = generate(if stdout {
        "import std.io fn main(){}"
    } else {
        "fn main(){}"
    });
    let marker = "  bl .Lfn0";
    assert_eq!(a.matches(marker).count(), 1);
    run_asm(&a.replace(marker, code))
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_denies_syscalls_and_full_width_stdout_fd() {
    // No harmful arguments or executable path; if enforcement regresses,
    // the syscall would be trivial or EFAULT, not modify external resources.
    for nr in [56, 63, 94, 117, 172, 198, 221, 0x4000_0040u32] {
        let hex = format!(
            "  movz x8, #{}\n  movk x8, #{}, lsl #16",
            nr & 0xffff,
            nr >> 16
        );
        let r = inject(
            true,
            &format!(
                "{hex}\n  movn x0, #0\n  mov x1, xzr\n  mov x2, xzr\n  mov x3, xzr\n  mov x4, xzr\n  mov x5, xzr\n  svc #0"
            ),
        );
        assert_eq!(r.status.signal(), Some(31), "syscall {nr}: {:?}", r.status);
        assert!(r.stdout.is_empty());
    }
    for (auth, setup) in [
        (true, "mov x0, #2"),
        (true, "mov x0, #1\n  movk x0, #1, lsl #32"),
        (false, "mov x0, #1"),
    ] {
        let r = inject(
            auth,
            &format!("  mov x8, #64\n  {setup}\n  mov x1, xzr\n  mov x2, xzr\n  svc #0"),
        );
        assert_eq!(r.status.signal(), Some(31), "stdout={auth}, setup={setup}");
    }
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_enforces_arch_and_fail_closed_startup() {
    let original = generate("import std.io fn main(){io.println(\"must not execute\")}");
    let old = "  .long 3221225655"; // AUDIT_ARCH_AARCH64 0xc00000b7
    assert_eq!(original.matches(old).count(), 1);
    let wrong = original.replace(old, "  .long 3221225534"); // AUDIT_ARCH_X86_64
    let killed = run_asm(&wrong);
    assert_eq!(killed.status.signal(), Some(31));
    assert!(killed.stdout.is_empty());
    for (from, to) in [
        ("  mov x0, #38\n  mov x1, #1", "  mov x0, #38\n  mov x1, #2"),
        (
            "  mov x0, #22\n  mov x1, #2",
            "  mov x0, #22\n  mov x1, #99",
        ),
    ] {
        assert_eq!(original.matches(from).count(), 1);
        let fail = run_asm(&original.replace(from, to));
        assert_eq!(fail.status.code(), Some(125));
        assert!(fail.stdout.is_empty());
    }
    let valid = run_asm(&generate(
        "import std.io fn main(){io.println(\"success\")}",
    ));
    assert!(valid.status.success());
    assert_eq!(valid.stdout, b"success\n");
    assert!(run_asm(&generate("fn main(){}")).status.success());
}

// Test-only probes operate on the generated native instructions; they are
// not expressible through Xeo source. Real kernel gating is run_asm's job.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_aggregate_padding_and_invalid_tag() {
    let asm = generate(
        "import std.io enum V{Small Large(n:Int,s:String)} fn main(){match V.Small(){Small=>{io.println(\"ok\")} Large(_,_)=>{}}}",
    );
    // Constructor's first zeroing store follows a materialized frame base.
    // Pre-dirty other words, then require actual zero fill at match dispatch.
    let zero = "  str xzr, [x9]";
    assert_eq!(asm.matches(zero).count(), 3);
    let dirty = asm.replacen(
        zero,
        "  mov x10, #77\n  str x10, [x9, #8]\n  str x10, [x9, #16]\n  str xzr, [x9]",
        1,
    );
    let tag = "  ldr x10, [x0]";
    assert_eq!(dirty.matches(tag).count(), 1);
    let checked = dirty.replace(tag, "  ldr x10, [x0, #8]\n  cbnz x10, .Larithmetic_fail\n  ldr x10, [x0, #16]\n  cbnz x10, .Larithmetic_fail\n  ldr x10, [x0]");
    let r = run_asm(&checked);
    assert!(r.status.success(), "{:?}", r.status);
    assert_eq!(r.stdout, b"ok\n");
    let corrupted = asm.replace(tag, "  mov x10, #99\n  str x10, [x0]\n  ldr x10, [x0]");
    let r = run_asm(&corrupted);
    assert_eq!(r.status.signal(), Some(5)); // A64 BRK => Linux SIGTRAP.
    assert!(r.stdout.is_empty());
}

// Test-only trusted assembly check, never exposed to Xeo source. Verify
// actual ARM move-source clearing without claiming secure zeroization.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_affine_move_clears_source_slot() {
    let asm = generate("import std.io fn main(){let a=own(42) let b=a io.println(take(b))}");
    let store = "  str xzr, [x9]";
    assert_eq!(asm.matches(store).count(), 2);
    let checked = asm.replacen(
        store,
        "  str xzr, [x9]\n  ldr x10, [x9]\n  cbnz x10, .Larithmetic_fail",
        1,
    );
    let r = run_asm(&checked);
    assert!(r.status.success(), "{:?}", r.status);
    assert_eq!(r.stdout, b"42\n");
}

// Test-only mutation of generated trusted assembly. Xeo source never
// exposes handle integers, raw data addresses or arbitrary syscall access.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_arena_integrity_release_and_startup_guard() {
    let asm = generate("import std.io fn main(){io.println(extract(allocate(42)))}");
    let call = "  bl .Larena_extract";
    let alloc = "  bl .Larena_allocate";
    assert_eq!(asm.matches(call).count(), 1);
    assert_eq!(asm.matches(alloc).count(), 1);
    for invalid in ["mov x0, xzr", "mov x0, #129", "movn x0, #0"] {
        let r = run_asm(&asm.replacen(call, &format!("  {invalid}\n{call}"), 1));
        assert_eq!(r.status.code(), Some(71));
        assert!(r.stdout.is_empty());
    }
    let duplicate = asm.replacen(
        call,
        "  str x0, [sp, #-16]!\n  bl .Larena_extract\n  ldr x0, [sp], #16\n  bl .Larena_extract",
        1,
    );
    assert_eq!(run_asm(&duplicate).status.code(), Some(71));
    let corrupt = "  adrp x9, .Larena_occupied\n  add x9, x9, :lo12:.Larena_occupied\n  mov w10, #2\n  strb w10, [x9]";
    for target in [alloc, call] {
        assert_eq!(
            run_asm(&asm.replacen(target, &format!("{corrupt}\n{target}"), 1))
                .status
                .code(),
            Some(71)
        );
    }
    let clear=asm.replacen(call,"  bl .Larena_extract\n  adrp x9, .Larena_data\n  add x9, x9, :lo12:.Larena_data\n  ldr x10, [x9]\n  cbnz x10, .Larithmetic_fail\n  adrp x9, .Larena_occupied\n  add x9, x9, :lo12:.Larena_occupied\n  ldrb w10, [x9]\n  cbnz w10, .Larithmetic_fail",1);
    let r = run_asm(&clear);
    assert!(r.status.success(), "{:?}", r.status);
    assert_eq!(r.stdout, b"42\n");
    // A failed kernel query and forced unsafe result both fail before
    // any source output. The latter avoids changing launcher personality.
    let query = "  mov x8, #92";
    assert_eq!(asm.matches(query).count(), 1);
    let failed = run_asm(&asm.replace(query, "  mov x8, #4095"));
    assert_eq!(failed.status.code(), Some(125));
    assert!(failed.stdout.is_empty());
    let test = "  tbnz x0, #22, .Lstartup_fail";
    assert_eq!(asm.matches(test).count(), 1);
    let unsafe_result = run_asm(&asm.replace(test, &format!("  orr x0, x0, #0x400000\n{test}")));
    assert_eq!(unsafe_result.status.code(), Some(125));
    assert!(unsafe_result.stdout.is_empty());
    // Query is startup-only: post-filter attempt must be killed.
    let forbidden = asm.replace("  bl .Lfn0", "  mov w0, #-1\n  mov x8, #92\n  svc #0");
    let r = run_asm(&forbidden);
    assert_eq!(r.status.signal(), Some(31));
    assert!(r.stdout.is_empty());
}

// Test-only status corruption and exact SP restoration on real ARM.
// User source cannot inspect status registers or mutate native instructions.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_typed_exception_status_and_partial_stack_guard() {
    let asm = generate(
        "import std.io type E=distinct Int fn fail() throws E{throw E(42)} fn main(){try{fail()}catch E as e{io.println(unwrap(e))}}",
    );
    let tag = "  movz x1, #1";
    assert_eq!(asm.matches(tag).count(), 1);
    let invalid = run_asm(&asm.replace(tag, "  movz x1, #99"));
    assert_eq!(invalid.status.signal(), Some(5));
    assert!(invalid.stdout.is_empty());
    let call = "  bl .Lfn0";
    assert_eq!(asm.matches(call).count(), 1);
    for corrupt in ["movz x1, #99", "movn x1, #0"] {
        let r = run_asm(&asm.replace(call, &format!("{call}\n  {corrupt}")));
        assert_eq!(r.status.signal(), Some(5));
        assert!(r.stdout.is_empty());
    }
    let valid = run_asm(&asm);
    assert!(valid.status.success());
    assert_eq!(valid.stdout, b"42\n");

    let partial = generate(
        "import std.io type E=distinct Int fn fail()->Int throws E{throw E(1)} fn sink(a:Int,b:Int,c:Int){} fn main(){try{sink(1,10+fail(),3)}catch E{} io.println(99)}",
    );
    // First push is in main's argument evaluation; no earlier routine
    // pushes or x19 use. The source body can never read x19.
    assert!(!partial.contains("x19"));
    let push = "  str x0, [sp, #-16]!";
    let check = "  movz x0, #99";
    assert_eq!(partial.matches(check).count(), 1);
    let checked = partial
        .replacen(push, &format!("  mov x19, sp\n{push}"), 1)
        .replace(
            check,
            &format!("  mov x10, sp\n  cmp x10, x19\n  b.ne .Larithmetic_fail\n{check}"),
        );
    let r = run_asm(&checked);
    assert!(r.status.success(), "{:?}", r.status);
    assert_eq!(r.stdout, b"99\n");
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_finalizer_pending_kind_and_nested_stack_guard() {
    let asm = generate("import std.io fn main(){try{io.println(1)}finally{io.println(2)} io.println(3)}");
    // Corrupt the read of the completion kind only, after one finalizer.
    let marker = "  ldr x10, [x9]\n  cbz x10, ";
    assert_eq!(asm.matches(marker).count(), 1);
    let corrupt = asm.replace(marker, "  ldr x10, [x9]\n  movz x10, #99\n  cbz x10, ");
    let r = run_asm(&corrupt);
    assert_eq!(r.status.signal(), Some(5));
    assert_eq!(r.stdout,b"1\n2\n");
    let r = run_asm(&asm);
    assert!(r.status.success());
    assert_eq!(r.stdout,b"1\n2\n3\n");

    let asm = generate("import std.io type E=distinct Int fn fail()->Int throws E{throw E(42)} fn sink(a:Int,b:Int,c:Int){} fn main(){try{try{sink(1,2+fail(),3)}finally{try{sink(4,5+fail(),6)}catch E{io.println(7)}}}catch E as e{io.println(unwrap(e))} io.println(99)}");
    let push = "  str x0, [sp, #-16]!";
    let check = "  movz x0, #99";
    assert!(!asm.contains("x19"));
    assert_eq!(asm.matches(check).count(),1);
    let checked=asm.replacen(push,&format!("  mov x19, sp\n{push}"),1).replace(check,
      &format!("  mov x10, sp\n  cmp x10, x19\n  b.ne .Larithmetic_fail\n{check}"));
    let r=run_asm(&checked);
    assert!(r.status.success(),"{:?}",r.status);
    assert_eq!(r.stdout,b"7\n42\n99\n");
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_exceptional_arena_release_and_status_guard() {
    let asm=generate("import std.io type E=distinct Int fn fail()->Int throws E{let a=allocate(123) throw E(42)} fn main(){let outer=allocate(777) try{let a=allocate(456) let n=5+fail()}catch E as e{io.println(99) io.println(unwrap(e)) let c=allocate(222)}finally{io.println(88) let f=allocate(333)} io.println(extract(outer))}");
    // First three cells were occupied before failure. At handler and
    // finalizer entry only the enclosing owner remains; abandoned payload
    // and occupancy are both cleared, not merely unavailable in source IR.
    let inspect=r#"  adrp x13, .Larena_occupied
  add x13, x13, :lo12:.Larena_occupied
  ldrb w14, [x13]
  cmp w14, #1
  b.ne .Larithmetic_fail
  ldrb w14, [x13, #1]
  cbnz w14, .Larithmetic_fail
  ldrb w14, [x13, #2]
  cbnz w14, .Larithmetic_fail
  adrp x13, .Larena_data
  add x13, x13, :lo12:.Larena_data
  ldr x14, [x13]
  cmp x14, #777
  b.ne .Larithmetic_fail
  ldr x14, [x13, #8]
  cbnz x14, .Larithmetic_fail
  ldr x14, [x13, #16]
  cbnz x14, .Larithmetic_fail
  mov x14, sp
  cmp x14, x19
  b.ne .Larithmetic_fail"#;
    let lhs="  movz x0, #5";
    assert_eq!(asm.matches(lhs).count(),1);
    assert!(!asm.contains("x19"));
    let mut checked=asm.replace(lhs,&format!("  mov x19, sp\n{lhs}"));
    for n in [99,88] {
        let marker=format!("  movz x0, #{n}");
        assert_eq!(checked.matches(&marker).count(),1);
        checked=checked.replace(&marker,&format!("{inspect}\n{marker}"));
    }
    let r=run_asm(&checked);
    assert!(r.status.success(),"{:?}",r.status);
    assert_eq!(r.stdout,b"99\n42\n88\n777\n");
    // Verify combined exception/arena profile has no additional kernel
    // authority: even its own pre-startup personality query is denied.
    let marker="  bl .Lfn1\n  mov x0, #0\n  b .Lexit";
    assert_eq!(asm.matches(marker).count(),1);
    let denied=run_asm(&asm.replace(marker,"  mov w0, #-1\n  mov x8, #92\n  svc #0\n  b .Lexit"));
    assert_eq!(denied.status.signal(),Some(31));
    assert!(denied.stdout.is_empty());
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux",target_arch = "aarch64",target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_raw_listener_exact_syscall_arguments_and_startup() {
    use std::net::{TcpListener,TcpStream};
    use std::io::Read;
    use std::time::{Duration,Instant};
    fn fixture()->(u16,String) {
        let listener=TcpListener::bind(("127.0.0.1",0)).unwrap();
        let port=listener.local_addr().unwrap().port();
        drop(listener);
        let m=xeo_compiler::manifest::Manifest::parse(&format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]\n")).unwrap();
        let p=xeo_compiler::check_with_manifest(&format!("import std.net fn main(){{net.serve({port},\"payload\")}}"),Some(&m)).unwrap();
        (port,aarch64::generate(&p).unwrap())
    }
    let sealed=".Llistener_sealed:\n";
    for nr in [25,56,57,63,64,92,198,200,201,203,221,222,436] {
        let (_,asm)=fixture();
        let injected=asm.replace(sealed,&format!("{sealed}  mov x0, xzr\n  mov x1, xzr\n  mov x2, xzr\n  mov x3, xzr\n  mov x4, xzr\n  mov x5, xzr\n  mov x8, #{nr}\n  svc #0\n  b .Lexit\n"));
        let r=run_asm(&injected);
        assert_eq!(r.status.signal(),Some(31),"syscall {nr}: {:?}",r.status);
        assert!(r.stdout.is_empty());
    }
    // Inject only argument mismatches into the trusted exact call setup.
    // No harmful arguments or arbitrary network destinations.
    for (marker,wrong) in [
        ("  mov x8, #73\n  svc #0","  movk x0, #1, lsl #32"),
        ("  mov x8, #73\n  svc #0","  mov x1, #2"),
        ("  mov x8, #73\n  svc #0","  movk x1, #1, lsl #32"),
        ("  mov x8, #73\n  svc #0","  add x2, x2, #8"),
        ("  mov x8, #73\n  svc #0","  movk x3, #1, lsl #32"),
        ("  mov x8, #73\n  svc #0","  mov x4, #8"),
    ] {
        let (_,asm)=fixture();
        assert_eq!(asm.matches(marker).count(),1);
        let r=run_asm(&asm.replace(marker,&format!("{wrong}\n{marker}")));
        assert_eq!(r.status.signal(),Some(31),"{wrong}: {:?}",r.status);
    }
    let accept="  mov x0, #3\n  mov x1, xzr\n  mov x2, xzr\n  movz x3, #0x0800\n  movk x3, #8, lsl #16\n";
    for wrong in ["mov x0, #4","movk x0, #1, lsl #32","mov x1, #1","movk x2, #1, lsl #32","mov x3, #0","movk x3, #1, lsl #32"] {
        let (_,asm)=fixture();
        let snippet=format!("{accept}  {wrong}\n  mov x8, #242\n  svc #0\n  b .Lexit\n");
        let r=run_asm(&asm.replace(sealed,&format!("{sealed}{snippet}")));
        assert_eq!(r.status.signal(),Some(31),"{wrong}: {:?}",r.status);
    }
    let send="  mov x0, #4\n  adrp x1, .Lpayload\n  add x1, x1, :lo12:.Lpayload\n  mov x2, #7\n  mov x3, #0x4000\n  mov x4, xzr\n  mov x5, xzr\n";
    for wrong in ["mov x0, #3","movk x0, #1, lsl #32","add x1, x1, #1","movk x1, #1, lsl #32","mov x2, #6","movk x2, #1, lsl #32","mov x3, #0","movk x3, #1, lsl #32","mov x4, #1","movk x5, #1, lsl #32"] {
        let (_,asm)=fixture();
        let snippet=format!("{send}  {wrong}\n  mov x8, #206\n  svc #0\n  b .Lexit\n");
        let r=run_asm(&asm.replace(sealed,&format!("{sealed}{snippet}")));
        assert_eq!(r.status.signal(),Some(31),"{wrong}: {:?}",r.status);
    }
    for (old,new) in [
        ("mov x8, #92","mov x8, #4095"),
        ("tbnz x0, #63, .Lstartup_fail\n  tbnz x0, #22, .Lstartup_fail","tbnz x0, #63, .Lstartup_fail\n  orr x0, x0, #0x400000\n  tbnz x0, #22, .Lstartup_fail"),
        ("mov x8, #436","mov x8, #4095"),
        ("svc #0\n  cmp x0, #3","svc #0\n  mov x0, #4\n  cmp x0, #3"),
        ("mov x0, #22\n  mov x1, #2","mov x0, #22\n  mov x1, #99"),
    ] {
        let (_,asm)=fixture();assert_eq!(asm.matches(old).count(),1);
        let r=run_asm(&asm.replace(old,new));assert_eq!(r.status.code(),Some(125),"{old}: {:?}",r.status);
    }
    let (_,asm)=fixture();
    let arch="  .long 3221225655"; // AUDIT_ARCH_AARCH64
    assert_eq!(asm.matches(arch).count(),1);
    let r=run_asm(&asm.replace(arch,"  .long 3221225534")); // AUDIT_ARCH_X86_64
    assert_eq!(r.status.signal(),Some(31));

    // Exercise actual kernel accept/send; force the observed return to be
    // short using test-only code after the real send, not a claimed failure
    // induced from an arbitrary external destination.
    let (port,asm)=fixture();
    let client=std::thread::spawn(move || {
        let deadline=Instant::now()+Duration::from_secs(5);
        loop {
            match TcpStream::connect(("127.0.0.1",port)) {
                Ok(mut c)=>{c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();let mut buf=vec![];c.read_to_end(&mut buf).unwrap();return buf;},
                Err(_)=>{assert!(Instant::now()<deadline,"no listener readiness");std::thread::sleep(Duration::from_millis(10));}
            }
        }
    });
    let marker="  mov x8, #206\n  svc #0\n  cmp x0, #7";
    assert_eq!(asm.matches(marker).count(),1);
    let r=run_asm(&asm.replace(marker,"  mov x8, #206\n  svc #0\n  mov x0, #6\n  cmp x0, #7"));
    assert_eq!(r.status.code(),Some(74));
    assert_eq!(client.join().unwrap(),b"payload");
}

// Test-only instrumentation is deliberately attached after the conditional
// asset/literal length selection, at the one common send flag instruction.
// Check this site on every host so a future assembler-source refactor cannot
// silently skip a real native test or fail before it reaches the kernel.
fn literal_http_first_send_probe(asm: &str) -> String {
    assert!(asm.contains(".set .Lhttp_asset, 0"));
    assert_eq!(asm.matches("  mov x2,x20").count(), 1);
    let marker = "  mov x3,#0x4000";
    assert_eq!(asm.matches(marker).count(),1);
    asm.replace(marker,"  cmp x21,#15\n  b.ne .Ltest_full_send\n  mov x2,#3\n.Ltest_full_send:\n  mov x3,#0x4000")
}
fn literal_http_transient_probe(asm:&str,nr:u32,error:u32,fail:&str)->String{
    assert!(asm.contains(".set .Lhttp_asset, 0"));
    let marker=format!("  mov x8, #{nr}\n  svc #0");
    let alternate=format!("  mov x8,#{nr}\n  svc #0");
    let marker=if asm.contains(&marker){marker}else{alternate};
    assert_eq!(asm.matches(&marker).count(),1);
    assert_eq!(asm.matches(fail).count(),1);
    asm.replace(&marker,&format!("  mov x0,#-{error}"))
        .replace(fail,&format!("{fail}\n  cbz x21,.Ltest_caps_ok\n  mov x0,#99\n  b .Lexit\n.Ltest_caps_ok:"))
}
#[test]
fn native_http_probe_instrumentation_sites_preflight_on_any_host(){
    let m=xeo_compiler::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18081]\n").unwrap();
    let p=xeo_compiler::check_with_manifest("import std.web fn main(){web.serve(18081,\"payload\")}",Some(&m)).unwrap();
    let asm=aarch64::generate(&p).unwrap();
    assert_eq!(asm.matches(".Llistener_sealed:\n").count(),1);
    let partial=literal_http_first_send_probe(&asm);
    assert_eq!(partial.matches(".Ltest_full_send:").count(),1);
    assert!(partial.contains("  mov x2,#3\n.Ltest_full_send:\n  mov x3,#0x4000"));
    assert_eq!(partial.matches("  mov x2,x20").count(),1);
    for (nr,error,fail) in [(207,11,".Lwait_fail:"),(206,4,".Lsend_fail:")] {
        let out=literal_http_transient_probe(&asm,nr,error,fail);
        assert_eq!(out.matches(".Ltest_caps_ok:").count(),1);
        assert!(out.contains(&format!("  mov x0,#-{error}")));
        assert!(out.contains(&format!("{fail}\n  cbz x21,.Ltest_caps_ok")));
    }
    let p=xeo_compiler::check_aarch64_with_asset_loader("import std.web fn main(){web.serveAsset(18081,\"index.html\")}",Some(&m), |_| Ok("root".into())).unwrap();
    let asm=aarch64::generate(&p).unwrap();
    assert!(asm.contains(".set .Lhttp_asset, 1"));
    assert_eq!(asm.matches("  mov x3,#0x4000").count(),1);
    assert_eq!(asm.matches(".Llistener_sealed:\n").count(),1);
    assert_eq!(asm.matches("  mov x2,x28").count(),1);
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux",target_arch = "aarch64",target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_literal_http_filter_partial_send_and_attempt_caps() {
    use std::{net::{TcpListener,TcpStream},io::{Read,Write},time::{Instant,Duration}};
    fn fixture()->(u16,String) {
        let listener=TcpListener::bind(("127.0.0.1",0)).unwrap();
        let port=listener.local_addr().unwrap().port();drop(listener);
        let m=xeo_compiler::manifest::Manifest::parse(&format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]\n")).unwrap();
        let p=xeo_compiler::check_with_manifest(&format!("import std.web fn main(){{web.serve({port},\"payload\")}}"),Some(&m)).unwrap();
        (port,aarch64::generate(&p).unwrap())
    }
    let seal=".Llistener_sealed:\n";
    for nr in [25,56,57,63,64,92,198,200,201,203,221,222,436]{
        let (_,asm)=fixture();let r=run_asm(&asm.replace(seal,&format!("{seal}  mov x0,xzr\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n  b .Lexit\n")));
        assert_eq!(r.status.signal(),Some(31),"syscall {nr}");
    }
    let recv="  mov x0,#4\n  adrp x1,.Lhttp_recv\n  add x1,x1,:lo12:.Lhttp_recv\n  mov x2,#512\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n";
    let send="  mov x0,#4\n  adrp x1,.Lhttp_send_chunk\n  add x1,x1,:lo12:.Lhttp_send_chunk\n  mov x2,#16\n  mov x3,#0x4000\n  mov x4,xzr\n  mov x5,xzr\n";
    for (nr,snippet,wrong) in [
        (207,recv,"mov x0,#3"),(207,recv,"movk x0,#1,lsl #32"),(207,recv,"add x1,x1,#1"),(207,recv,"movk x1,#1,lsl #32"),(207,recv,"mov x2,#513"),(207,recv,"movk x2,#1,lsl #32"),
        (207,recv,"mov x3,#1"),(207,recv,"movk x3,#1,lsl #32"),(207,recv,"mov x4,#1"),(207,recv,"movk x5,#1,lsl #32"),
        (206,send,"mov x0,#3"),(206,send,"movk x0,#1,lsl #32"),(206,send,"add x1,x1,#1"),(206,send,"movk x1,#1,lsl #32"),(206,send,"mov x2,#0"),(206,send,"mov x2,#2049"),
        (206,send,"movk x2,#1,lsl #32"),(206,send,"mov x3,#0"),(206,send,"movk x3,#1,lsl #32"),(206,send,"mov x4,#1"),(206,send,"movk x5,#1,lsl #32"),
    ]{
        let (_,asm)=fixture();let r=run_asm(&asm.replace(seal,&format!("{seal}{snippet}  {wrong}\n  mov x8,#{nr}\n  svc #0\n  b .Lexit\n")));
        assert_eq!(r.status.signal(),Some(31),"{nr} {wrong}");
    }
    fn exchange(port:u16,asm:&str)->(Output,Vec<u8>){
        let client=std::thread::spawn(move||{
            let deadline=Instant::now()+Duration::from_secs(5);
            loop{
                match TcpStream::connect(("127.0.0.1",port)){
                    Ok(mut c)=>{
                        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                        let mut b=vec![];
                        if let Err(e)=c.read_to_end(&mut b){assert_eq!(e.kind(),std::io::ErrorKind::ConnectionReset);}
                        return b;
                    }
                    Err(_)=>{assert!(Instant::now()<deadline,"HTTP listener never ready");std::thread::sleep(Duration::from_millis(10));}
                }
            }
        });
        let out=run_asm(asm);(out,client.join().unwrap())
    }
    // Reduce only the *actual* first send request to three bytes. Its
    // actual return drives the ordinary advancement and remaining sends.
    let (port,asm)=fixture();
    let partial=literal_http_first_send_probe(&asm);
    let (r,bytes)=exchange(port,&partial);
    assert!(r.status.success(),"{:?}",r.status);
    assert_eq!(bytes,b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 7\r\nConnection: close\r\n\r\npayload");
    // Test-only deterministic transient results: leave real input pending
    // so each poll stays readable, and never claim any unsent bytes.
    for (nr,error,fail,code) in [(207,11,".Lwait_fail:",75),(206,4,".Lsend_fail:",74)]{
        let (port,asm)=fixture();
        // Verify all sixteen attempts exhausted before entering the fail label.
        let changed=literal_http_transient_probe(&asm,nr,error,fail);
        let (r,bytes)=exchange(port,&changed);
        assert_eq!(r.status.code(),Some(code));assert!(bytes.is_empty());
    }
}

#[test]
#[cfg_attr(
    not(all(target_os = "linux",target_arch = "aarch64",target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_embedded_html_full_snapshot_partial_send_and_cap() {
    use std::{net::{TcpListener,TcpStream},io::{Read,Write},time::{Instant,Duration}};
    fn fixture(body:&str)->(u16,String) {
        let s=TcpListener::bind(("127.0.0.1",0)).unwrap();
        let port=s.local_addr().unwrap().port();drop(s);
        let m=xeo_compiler::manifest::Manifest::parse(&format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]\n")).unwrap();
        let p=xeo_compiler::check_aarch64_with_asset_loader(&format!("import std.web fn main(){{web.serveAsset({port},\"index.html\")}}"),Some(&m),|name|{
            assert_eq!(name,"index.html");Ok(body.to_owned())
        }).unwrap();
        (port,aarch64::generate(&p).unwrap())
    }
    fn exchange(port:u16,asm:&str)->(Output,Vec<u8>){
        let client=std::thread::spawn(move||{
            let deadline=Instant::now()+Duration::from_secs(5);
            loop {
                match TcpStream::connect(("127.0.0.1",port)) {
                    Ok(mut c)=>{
                        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                        let mut b=Vec::new();
                        if let Err(e)=c.read_to_end(&mut b){assert_eq!(e.kind(),std::io::ErrorKind::ConnectionReset);}
                        return b;
                    }
                    Err(_)=>{assert!(Instant::now()<deadline,"HTML listener not ready");std::thread::sleep(Duration::from_millis(10));}
                }
            }
        });
        let out=run_asm(asm);(out,client.join().unwrap())
    }
    let body="é\0abc\r\n".repeat(2048);
    assert_eq!(body.len(),16384);
    let expected=format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 16384\r\nConnection: close\r\n\r\n{body}").into_bytes();
    let (port,asm)=fixture(&body);
    let (r,b)=exchange(port,&asm);assert!(r.status.success());assert_eq!(b,expected);
    let marker="  mov x3,#0x4000";
    for (cap,status) in [(600,0),(128,74)] {
        let (port,asm)=fixture(&body);assert_eq!(asm.matches(marker).count(),1);
        // Actual individual send requests reduced, not simulated return
        // values. Remaining advancement uses the real kernel byte count.
        let modified=asm.replace(marker,&format!("  cmp x2,#{cap}\n  b.ls .Ltest_send_len_ok\n  mov x2,#{cap}\n.Ltest_send_len_ok:\n{marker}"));
        let (r,b)=exchange(port,&modified);
        assert_eq!(r.status.code(),Some(status));
        if status==0{assert_eq!(b,expected);}else{assert_eq!(b,expected[..4096]);}
    }
    let sealed=".Llistener_sealed:\n";
    for nr in [25,56,57,61,63,64,92,198,203,221,222,436,437]{
        let (_,asm)=fixture("<p>root</p>");
        let injected=asm.replace(sealed,&format!("{sealed}  mov x0,xzr\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n  b .Lexit\n"));
        assert_eq!(run_asm(&injected).status.signal(),Some(31),"syscall {nr}");
    }
    for (reg,value) in [("x2","2049"),("x0","3"),("x3","0")] {
        let (_,asm)=fixture("<p>root</p>");
        let injection=format!("{sealed}  mov x0,#4\n  adrp x1,.Lhttp_send_chunk\n  add x1,x1,:lo12:.Lhttp_send_chunk\n  mov x2,#16\n  mov x3,#0x4000\n  mov x4,xzr\n  mov x5,xzr\n  mov {reg},#{value}\n  mov x8,#206\n  svc #0\n  b .Lexit\n");
        assert_eq!(run_asm(&asm.replace(sealed,&injection)).status.signal(),Some(31));
    }
}

fn sequential_probe_fixture(port:u16,budget:u8)->String{
    let m=xeo_compiler::manifest::Manifest::parse(&format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]\n")).unwrap();
    let p=xeo_compiler::check_aarch64_with_asset_loader(&format!("import std.web fn main(){{web.serveAssetMany({port},\"index.html\",{budget})}}"),Some(&m), |_|Ok("<p>root</p>".into())).unwrap();
    aarch64::generate(&p).unwrap()
}
fn sequential_clear_probe(asm:&str,first:u32)->String{
    let words=if asm.contains(".set .Lhttp_site, 1"){834}else{832};
    let marker="  b .Lhttp_accept_next";
    assert!(asm.contains(".set .Lhttp_many, 1") && asm.contains(".set .Lhttp_budget, 2"));
    assert_eq!(asm.matches(marker).count(),1);
    let check=format!(r#"  adrp x9,.Lhttp_request
  add x9,x9,:lo12:.Lhttp_request
  mov x10,#{words}
.Ltest_check_clear:
  ldr x11,[x9],#8
  cbnz x11,.Ltest_cleanup_failed
  subs x10,x10,#1
  b.ne .Ltest_check_clear
  ldr w11,[x9]
  cmp w11,#1
  b.ne .Ltest_cleanup_failed
  ldr w11,[x9,#4]
  cmp w11,#{first}
  b.ne .Ltest_cleanup_failed
  orr x11,x19,x20
  orr x11,x11,x21
  orr x11,x11,x22
  orr x11,x11,x23
  orr x11,x11,x24
  orr x11,x11,x25
  orr x11,x11,x26
  orr x11,x11,x27
  orr x11,x11,x28
  cbnz x11,.Ltest_cleanup_failed
{marker}
.Ltest_cleanup_failed:
  mov x0,#99
  b .Lexit"#);
    asm.replace(marker,&check)
}
fn sequential_close_failure_probe(asm:&str)->String{
    let marker="  mov x8,#57\n  svc #0\n  cbnz x0,.Lhttp_close_fail";
    assert_eq!(asm.matches(marker).count(),1);
    asm.replace(marker,"  mov x8,#57\n  svc #0\n  mov x0,#1\n  cbnz x0,.Lhttp_close_fail")
}
#[test]
fn sequential_native_probe_instrumentation_preflight(){
    let asm=sequential_probe_fixture(18083,2);
    assert_eq!(asm.matches(".Llistener_sealed:\n").count(),1);
    assert_eq!(asm.matches("  str xzr,[x9],#8").count(),1);
    let clean=sequential_clear_probe(&asm,76);
    assert_eq!(clean.matches(".Ltest_check_clear:").count(),1);
    assert_eq!(clean.matches(".Ltest_cleanup_failed:").count(),1);
    let failed=sequential_close_failure_probe(&asm);
    assert_eq!(failed.matches("  mov x8,#57\n  svc #0\n  mov x0,#1").count(),1);
}
#[test]
#[cfg_attr(
    not(all(target_os = "linux",target_arch = "aarch64",target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_sequential_client_clear_budget_and_close_guard(){
    use std::{net::{TcpListener,TcpStream},io::{Read,Write},time::{Instant,Duration}};
    fn fixture(budget:u8)->(u16,String){
        let s=TcpListener::bind(("127.0.0.1",0)).unwrap();let p=s.local_addr().unwrap().port();drop(s);
        (p,sequential_probe_fixture(p,budget))
    }
    fn exchange(port:u16,asm:&str,requests:Vec<&'static [u8]>)->(Output,Vec<Vec<u8>>){
        let client=std::thread::spawn(move||{
            let mut out=vec![];
            for req in requests{
                let deadline=Instant::now()+Duration::from_secs(5);
                loop{
                    match TcpStream::connect(("127.0.0.1",port)){
                        Ok(mut c)=>{
                            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            c.write_all(req).unwrap();let mut b=vec![];
                            if let Err(e)=c.read_to_end(&mut b){assert_eq!(e.kind(),std::io::ErrorKind::ConnectionReset);}
                            out.push(b);break;
                        }
                        Err(_)=>{assert!(Instant::now()<deadline,"sequential listener not ready");std::thread::sleep(Duration::from_millis(10));}
                    }
                }
            }
            out
        });
        let r=run_asm(asm);(r,client.join().unwrap())
    }
    let good=b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice();
    let bad=b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".as_slice();
    let response=b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<p>root</p>".to_vec();
    for (first,req) in [(0,good),(76,bad)]{
        let (port,asm)=fixture(2);let checked=sequential_clear_probe(&asm,first);
        let (r,b)=exchange(port,&checked,vec![req,good]);
        assert_eq!(r.status.code(),Some(first as i32));
        assert_eq!(b[0],if first==0{response.clone()}else{vec![]});
        assert_eq!(b[1],response);
    }
    let (port,asm)=fixture(2);let (r,b)=exchange(port,&sequential_close_failure_probe(&asm),vec![good]);
    assert_eq!(r.status.code(),Some(77));assert_eq!(b,vec![response]);
    let seal=".Llistener_sealed:\n";
    for wrong in ["mov x0,#3","mov x0,#0","mov x0,#4\n  movk x0,#1,lsl #32"]{
        let (_,asm)=fixture(2);
        let injected=asm.replace(seal,&format!("{seal}  {wrong}\n  mov x8,#57\n  svc #0\n  b .Lexit\n"));
        assert_eq!(run_asm(&injected).status.signal(),Some(31));
    }
    for nr in [25,56,61,63,64,92,198,203,221,222,436,437]{
        let (_,asm)=fixture(2);
        let injected=asm.replace(seal,&format!("{seal}  mov x0,xzr\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n  b .Lexit\n"));
        assert_eq!(run_asm(&injected).status.signal(),Some(31),"syscall {nr}");
    }
}

fn site_probe_fixture(port:u16,budget:u8)->String{
    let m=xeo_compiler::manifest::Manifest::parse(&format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]\n")).unwrap();
    let p=xeo_compiler::check_aarch64_with_asset_loader(&format!("import std.web fn main(){{web.serveSite({port},{budget},\"index.html\",\"style.css\",\"app.js\")}}"),Some(&m),|name|Ok(match name{"index.html"=>"H".into(),"style.css"=>"C".repeat(16384),"app.js"=>"J".into(),_=>panic!()})).unwrap();
    aarch64::generate(&p).unwrap()
}
fn site_send_cap_probe(asm:&str,cap:u32)->String{
    let marker="  mov x3,#0x4000";
    assert_eq!(asm.matches(marker).count(),1);
    asm.replace(marker,&format!("  cmp x2,#{cap}\n  b.ls .Ltest_site_send_len_ok\n  mov x2,#{cap}\n.Ltest_site_send_len_ok:\n{marker}"))
}
#[test]
fn site_native_probe_instrumentation_preflight(){
    let asm=site_probe_fixture(18084,2);
    assert!(asm.contains(".set .Lhttp_site, 1"));
    assert_eq!(asm.matches(".Lsite_route_found:").count(),1);
    let clean=sequential_clear_probe(&asm,76);
    assert_eq!(clean.matches("  mov x10,#834\n.Ltest_check_clear:").count(),1);
    assert_eq!(site_send_cap_probe(&asm,600).matches(".Ltest_site_send_len_ok:").count(),1);
    assert_eq!(sequential_close_failure_probe(&asm).matches("  mov x8,#57\n  svc #0\n  mov x0,#1").count(),1);
}
#[test]
#[cfg_attr(
    not(all(target_os = "linux",target_arch = "aarch64",target_endian = "little")),
    ignore = "requires real Linux AArch64 kernel"
)]
fn real_kernel_site_selected_response_clear_partial_and_close(){
    use std::{net::{TcpListener,TcpStream},io::{Read,Write},time::{Instant,Duration}};
    fn fixture(budget:u8)->(u16,String){
        let s=TcpListener::bind(("127.0.0.1",0)).unwrap();let p=s.local_addr().unwrap().port();drop(s);
        (p,site_probe_fixture(p,budget))
    }
    fn exchange(port:u16,asm:&str,requests:Vec<&'static [u8]>)->(Output,Vec<Vec<u8>>){
        let client=std::thread::spawn(move||{
            let mut out=vec![];
            for req in requests{
                let deadline=Instant::now()+Duration::from_secs(5);
                loop{
                    match TcpStream::connect(("127.0.0.1",port)){
                        Ok(mut c)=>{
                            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                            c.write_all(req).unwrap();let mut b=vec![];
                            if let Err(e)=c.read_to_end(&mut b){assert_eq!(e.kind(),std::io::ErrorKind::ConnectionReset);}
                            out.push(b);break;
                        }
                        Err(_)=>{assert!(Instant::now()<deadline,"site listener not ready");std::thread::sleep(Duration::from_millis(10));}
                    }
                }
            }
            out
        });
        let r=run_asm(asm);(r,client.join().unwrap())
    }
    let css=b"GET /style.css HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice();
    let js=b"GET /app.js HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice();
    let bad=b"GET /style.css HTTP/1.1\r\nHost: evil\r\n\r\n".as_slice();
    let css_response=format!("HTTP/1.1 200 OK\r\nContent-Type: text/css; charset=utf-8\r\nContent-Length: 16384\r\nConnection: close\r\n\r\n{}","C".repeat(16384)).into_bytes();
    let js_response=b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript; charset=utf-8\r\nContent-Length: 1\r\nConnection: close\r\n\r\nJ".to_vec();
    for (first,req) in [(0,css),(76,bad)]{
        let (port,asm)=fixture(2);
        let checked=sequential_clear_probe(&asm,first);
        let (r,b)=exchange(port,&site_send_cap_probe(&checked,600),vec![req,js]);
        assert_eq!(r.status.code(),Some(first as i32));
        assert_eq!(b[0],if first==0{css_response.clone()}else{vec![]});
        assert_eq!(b[1],js_response);
    }
    let (port,asm)=fixture(2);let checked=sequential_clear_probe(&asm,74);
    let (r,b)=exchange(port,&site_send_cap_probe(&checked,128),vec![css,js]);
    assert_eq!(r.status.code(),Some(74));assert_eq!(b[0],css_response[..4096]);assert_eq!(b[1],js_response);
    let (port,asm)=fixture(2);let (r,b)=exchange(port,&sequential_close_failure_probe(&asm),vec![js]);
    assert_eq!(r.status.code(),Some(77));assert_eq!(b,vec![js_response]);
}

#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_verified_functions_agree_with_all_finite_valuations() {
    let src = r#"import std.io
        fn fits(a:UInt8,b:UInt8)->Bool
            ensures result == (UInt16(a)+UInt16(b)<=255)
        {return a<=255-b}
        fn signed_rem(a:Int8)->Int8 ensures result == Int8(Int16(a)%3) {return a%3}
        fn guarded(x:UInt8)->Bool ensures result {return x==0 || 255/x>0}
        fn flip(x:Bool)->Bool ensures result != x {return !x}
        fn main(){
            var a:UInt16=0
            var pairs:UInt32=0
            while a<256{
                var b:UInt16=0
                while b<256{
                    if fits(UInt8(a),UInt8(b)) != (a+b<=255){io.println("mismatch");return;}
                    pairs+=1
                    b+=1
                }
                if !guarded(UInt8(a)){io.println("guard mismatch");return;}
                a+=1
            }
            var s:Int16=-128
            var signed:UInt16=0
            while s<=127{
                if Int16(signed_rem(Int8(s))) != s%3 {io.println("signed mismatch");return;}
                signed+=1
                s+=1
            }
            if flip(true) || !flip(false){io.println("Bool mismatch");return;}
            io.println(pairs)
            io.println(signed)
            io.println("verified native differential complete")
        }"#;
    let ir=check(src).unwrap();let asm=aarch64::generate(&ir).unwrap();
    assert_eq!(
        ir.proofs.iter().map(|p| p.valuations).collect::<Vec<_>>(),
        [65536, 256, 256, 2]
    );
    let out = run_asm(&asm);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"65536\n256\nverified native differential complete\n"
    );
}

#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_precondition_gate_matches_all_admitted_inputs() {
    let src = r#"import std.io
        fn divide(a:UInt8,b:UInt8)->UInt8
            requires b!=0 ensures result<=a
        {return a/b}
        fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x {return x+1}
        fn signed(x:Int8)->Int8 requires x!=-128 ensures result == -x {return -x}
        fn main(){
            var a:UInt16=0
            var checked:UInt32=0
            while a<256{
                var b:UInt16=1
                while b<256{if UInt16(divide(UInt8(a),UInt8(b))) != a/b{io.println("mismatch");return;}checked+=1 b+=1}
                a+=1
            }
            var x:UInt16=0
            while x<255{if UInt16(inc(UInt8(x))) != x+1{io.println("increment mismatch");return;}x+=1}
            var s:Int16=-127
            while s<=127{if Int16(signed(Int8(s))) != -s{io.println("signed mismatch");return;}s+=1}
            io.println(checked)
            io.println("admitted native differential complete")
        }"#;
    let ir=check(src).unwrap();let asm=aarch64::generate(&ir).unwrap();
    assert_eq!(
        ir.proofs.iter().map(|p| p.admitted).collect::<Vec<_>>(),
        [65280, 255, 255]
    );
    assert_eq!(asm.matches("cbz x0, .Lcontract_fail").count(), 3);
    let out = run_asm(&asm);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"65280\nadmitted native differential complete\n"
    );
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_false_precondition_is_fatal_before_body_even_from_other_callers() {
    let bads=[
        "import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(\"before\") io.println(inc(UInt8(255))) io.println(\"after\")}",
        "import std.io fn div(a:UInt8,b:UInt8)->UInt8 requires b!=0 ensures result<=a{return a/b} fn relay(x:UInt8)->UInt8{return div(UInt8(1),x)} fn main(){io.println(\"before\") io.println(relay(UInt8(0)))}",
        "import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn invoke<T>(v:T)->UInt8{return inc(UInt8(v))} fn main(){io.println(\"before\") io.println(invoke::<UInt8>(255))}",
        "import std.io fn arg()->UInt8{io.println(\"before\") return 255} fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(inc(arg()))}",
    ];
    for src in bads {
        let out = run_asm(&generate(src));
        assert_eq!(out.status.code(), Some(78), "{src}: {:?}", out.status);
        assert_eq!(out.stdout, b"before\n");
    }
    let valid=run_asm(&generate("import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(inc(UInt8(254)))}"));
    assert!(valid.status.success());
    assert_eq!(valid.stdout, b"255\n");
    let bad=run_asm(&generate("fn guarded(x:Int8)->Int8 requires x!=-128 ensures result == -x{return -x} fn main(){let z=guarded(Int8(-128))}"));
    assert_eq!(bad.status.code(), Some(78));
}

#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_finite_profile_guard_and_syscall_authority() {
    let src="fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){let y=inc(UInt8(255))}";
    let asm=generate(src);
    let marker="  cbz x0, .Lcontract_fail";
    assert_eq!(asm.matches(marker).count(),1);
    // With a fatal test-only body sentinel, failure must still be 78,
    // not success or a machine trap. No application-level escape exists.
    let changed=asm.replace(marker,&format!("{marker}\n  brk #0"));
    assert_eq!(run_asm(&changed).status.code(),Some(78));
    let p=check(src).unwrap();
    let main=format!("  bl .Lfn{}",p.main);
    assert_eq!(asm.matches(&main).count(),1);
    for nr in [56,64,92,198,203,221,222,226]{
        let altered=asm.replace(&main,&format!("  mov x0,#1\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n{main}"));
        assert_eq!(run_asm(&altered).status.signal(),Some(31),"syscall {nr}");
    }
}

fn heap_fixture(src:&str,pages:u8)->String{
    let m=xeo_compiler::manifest::Manifest::parse(&format!("[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.heap]\npages={pages}\n")).unwrap();
    let p=xeo_compiler::check_with_manifest(src,Some(&m)).unwrap();
    aarch64::generate(&p).unwrap()
}
fn heap_inject(asm:&str,body:&str)->String{
    let marker=".Lfn0:\n";
    assert_eq!(asm.matches(marker).count(),1);
    asm.replace(marker,&format!("{marker}{body}\n"))
}
#[test]
fn heap_native_probe_instrumentation_preflight(){
    let asm=heap_fixture("import std.heap fn main(){let h=heap.box(1)}",1);
    for marker in ["  mov x1,#.Lheap_bytes","  mov x8,#222\n  svc #0","  tbnz x0, #22, .Lstartup_fail",".Lfn0:\n",".Lheap_allocate:",".Lheap_release:",".Lheap_consume:"]{
        assert_eq!(asm.matches(marker).count(),1,"marker {marker}");
    }
    assert!(heap_inject(&asm,"  brk #0").contains(".Lfn0:\n  brk #0"));
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_owned_heap_generation_capacity_and_zeroized_blocks(){
    let asm=heap_fixture("import std.heap fn main(){let h=heap.box(1)}",1);
    let probe=|body:&str|run_asm(&heap_inject(&asm,body));
    for h in ["0","1","128","133","-1"]{
        assert_eq!(probe(&format!("  mov x0,#{h}\n  bl .Lheap_release\n  brk #0")).status.code(),Some(97),"handle {h}");
    }
    let stale=r#"  sub sp,sp,#16
  mov x19,#42
  str x19,[sp]
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  mov x19,x0
  bl .Lheap_release
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  mov x0,x19
  bl .Lheap_release
  brk #0"#;
    assert_eq!(probe(stale).status.code(),Some(97));
    let wrong=r#"  sub sp,sp,#16
  mov x9,#42
  str x9,[sp]
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  mov x1,sp
  mov x2,#2
  bl .Lheap_consume
  brk #0"#;
    assert_eq!(probe(wrong).status.code(),Some(97));
    for (ptr,width) in [("xzr",1),("sp",0),("sp",65)]{
        assert_eq!(probe(&format!("  mov x0,{ptr}\n  mov x1,#{width}\n  bl .Lheap_allocate\n  brk #0")).status.code(),Some(97));
    }
    let dirty=r#"  adrp x19,.Lheap_base
  add x19,x19,:lo12:.Lheap_base
  ldr x19,[x19]
  add x9,x19,#16
  mov x10,#64
  mov x11,#-1
.Ltest_dirty:
  str x11,[x9],#8
  subs x10,x10,#1
  b.ne .Ltest_dirty
  sub sp,sp,#16
  mov x9,#42
  str x9,[sp]
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  mov x20,x0
  ldr x9,[x19,#16]
  cmp x9,#42
  b.ne .Lheap_invalid
  add x9,x19,#24
  mov x10,#63
.Ltest_clear_before:
  ldr x11,[x9],#8
  cbnz x11,.Lheap_invalid
  subs x10,x10,#1
  b.ne .Ltest_clear_before
  mov x0,x20
  bl .Lheap_release
  ldr x9,[x19,#8]
  cbnz x9,.Lheap_invalid
  add x9,x19,#16
  mov x10,#64
.Ltest_clear_after:
  ldr x11,[x9],#8
  cbnz x11,.Lheap_invalid
  subs x10,x10,#1
  b.ne .Ltest_clear_after
  mov x0,xzr
  b .Lexit"#;
    assert_eq!(probe(dirty).status.code(),Some(0));
    let full_copy=r#"  sub sp,sp,#1024
  mov x9,sp
  mov x10,#64
.Ltest_full_fill:
  str x10,[x9],#8
  subs x10,x10,#1
  b.ne .Ltest_full_fill
  mov x0,sp
  mov x1,#64
  bl .Lheap_allocate
  add x1,sp,#512
  mov x2,#64
  bl .Lheap_consume
  add x9,sp,#512
  mov x10,#64
.Ltest_full_copy:
  ldr x11,[x9],#8
  cmp x11,x10
  b.ne .Lheap_invalid
  subs x10,x10,#1
  b.ne .Ltest_full_copy
  adrp x9,.Lheap_base
  add x9,x9,:lo12:.Lheap_base
  ldr x9,[x9]
  ldr x10,[x9,#8]
  cbnz x10,.Lheap_invalid
  add x9,x9,#16
  mov x10,#64
.Ltest_full_zero:
  ldr x11,[x9],#8
  cbnz x11,.Lheap_invalid
  subs x10,x10,#1
  b.ne .Ltest_full_zero
  mov x0,xzr
  b .Lexit"#;
    assert_eq!(probe(full_copy).status.code(),Some(0));
    let generation=r#"  adrp x19,.Lheap_base
  add x19,x19,:lo12:.Lheap_base
  ldr x19,[x19]
  mov x9,#0x1ffffffffffffff
  sub x9,x9,#1
  str x9,[x19]
  sub sp,sp,#16
  mov x9,#7
  str x9,[sp]
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  mov x9,#0xffffffffffffff81
  cmp x0,x9
  b.ne .Lheap_invalid
  bl .Lheap_release
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  cmp x0,#130
  b.ne .Lheap_invalid
  mov x0,xzr
  b .Lexit"#;
    assert_eq!(probe(generation).status.code(),Some(0));
    let retired=r#"  adrp x9,.Lheap_base
  add x9,x9,:lo12:.Lheap_base
  ldr x9,[x9]
  mov x10,#0x1ffffffffffffff
  str x10,[x9]
  str x10,[x9,#1024]
  str x10,[x9,#2048]
  str x10,[x9,#3072]
  sub sp,sp,#16
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  brk #0"#;
    assert_eq!(probe(retired).status.code(),Some(98));
    for (offset,value) in [(0,"-1"),(8,"65"),(8,"1")]{
        let corrupt=format!("  adrp x9,.Lheap_base\n  add x9,x9,:lo12:.Lheap_base\n  ldr x9,[x9]\n  mov x10,#{value}\n  str x10,[x9,#{offset}]\n  sub sp,sp,#16\n  mov x0,sp\n  mov x1,#1\n  bl .Lheap_allocate\n  brk #0");
        assert_eq!(probe(&corrupt).status.code(),Some(97));
    }
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_owned_heap_startup_and_postfilter_memory_denials(){
    let asm=heap_fixture("import std.heap fn main(){let h=heap.box(1)}",1);
    for nr in [56,63,64,92,198,203,214,215,216,221,222,226,233,283]{
        let injected=heap_inject(&asm,&format!("  mov x0,xzr\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n  brk #0"));
        assert_eq!(run_asm(&injected).status.signal(),Some(31),"syscall {nr}");
    }
    let mmap="  mov x1,#.Lheap_bytes";
    assert_eq!(asm.matches(mmap).count(),1);
    assert_eq!(run_asm(&asm.replace(mmap,"  mov x1,xzr")).status.code(),Some(125));
    let personality="  mov x8, #92\n  svc #0";
    assert_eq!(asm.matches(personality).count(),1);
    assert_eq!(run_asm(&asm.replace(personality,"  mov x8, #4095\n  svc #0")).status.code(),Some(125));
    let nx="  tbnz x0, #22, .Lstartup_fail";
    assert_eq!(asm.matches(nx).count(),1);
    assert_eq!(run_asm(&asm.replace(nx,&format!("  orr x0,x0,#0x400000\n{nx}"))).status.code(),Some(125));
    let aligned="  tst x0,#4095";
    assert_eq!(asm.matches(aligned).count(),1);
    assert_eq!(run_asm(&asm.replace(aligned,&format!("  orr x0,x0,#1\n{aligned}"))).status.code(),Some(125));
}

fn checked_heap_unwind_fixture()->(String,String){
    let raw=heap_fixture("import std.heap import std.io type E=distinct Int fn fail()->Int throws E{let h=heap.box(4) throw E(8)} fn main(){let outer=heap.box(42) try{let a=heap.box(1) let b=heap.box(2) let v=10+fail()}catch E as e{let a=heap.box(5) let b=heap.box(6) let c=heap.box(7) io.println(unwrap(e))}finally{let a=heap.box(5) let b=heap.box(6) let c=heap.box(7)} io.println(heap.unbox(outer))}",1);
    let marker="  str xzr, [x9]\n  bl .Lheap_release";
    let count=raw.matches(marker).count();
    assert!(count>=6);
    assert_eq!(count,raw.matches("  bl .Lheap_release").count());
    let instrumented=raw.replace(marker,"  str xzr, [x9]\n  ldr x10,[x9]\n  cbnz x10,.Ltest_heap_root_not_zero\n  bl .Lheap_release");
    let instrumented=format!("{instrumented}\n.text\n.Ltest_heap_root_not_zero:\n  brk #0\n");
    assert_eq!(instrumented.matches("cbnz x10,.Ltest_heap_root_not_zero").count(),count);
    (raw,instrumented)
}
#[test]
fn exceptional_heap_unwind_probe_preflight(){
    let (raw,checked)=checked_heap_unwind_fixture();
    assert_ne!(raw,checked);
    assert_eq!(raw.matches(".Lheap_release:").count(),1);
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_exceptional_heap_clear_root_before_release_and_preserve_completion(){
    let (raw,checked)=checked_heap_unwind_fixture();
    for asm in [&raw,&checked] {
        let result=run_asm(asm);
        assert_eq!(result.status.code(),Some(0));
        assert_eq!(result.stdout,b"8\n42\n");
    }
    let marker=".Lheap_release:\n";
    // Reach the actual recoverable resource-release path with the same
    // filter and deliberately attempt forbidden post-startup mmap.
    let probe=raw.replace(marker,&format!("{marker}  mov x8,#222\n  svc #0\n  brk #0\n"));
    assert_eq!(run_asm(&probe).status.signal(),Some(31));
}

fn local_loan_kernel_fixture()->(String,String){
    let src="import std.io fn main(){var x=40 let r=&mut x; *r=42 io.println(*r) io.println(x)}";
    let p=check(src).unwrap();
    assert!(aarch64::uses_local_loans(&p));
    let raw=aarch64::generate(&p).unwrap();
    // The pointer has just been dereferenced in the actual native loan body.
    // This test-only alteration is never part of the language or compiler.
    let marker="  ldr x0, [x0]\n";
    assert_eq!(raw.matches(marker).count(),1);
    let probe=raw.replace(marker,&format!("{marker}  mov x8,#222\n  svc #0\n  brk #0\n"));
    (raw,probe)
}
#[test]
fn local_loan_kernel_probe_preflight(){
    let (raw,probe)=local_loan_kernel_fixture();
    assert_eq!(probe.matches("  mov x8,#222\n  svc #0\n  brk #0").count(),1);
    assert_ne!(raw,probe);
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_local_loan_stack_value_and_denied_mapping(){
    let (raw,probe)=local_loan_kernel_fixture();
    let report=run_asm(&raw);
    assert_eq!(report.status.code(),Some(0));
    assert_eq!(report.stdout,b"42\n42\n");
    assert_eq!(run_asm(&probe).status.signal(),Some(31));
}

fn gc_fixture()->String{
    let m=xeo_compiler::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[memory.gc]\npages=1\n").unwrap();
    let p=xeo_compiler::check_with_manifest("import std.gc fn main(){gc.collect()}",Some(&m)).unwrap();
    aarch64::generate(&p).unwrap()
}
fn gc_probe(asm:&str,body:&str)->String{
    let marker=".Lfn0:\n";assert_eq!(asm.matches(marker).count(),1);
    asm.replace(marker,&format!("{marker}{body}\n"))
}
#[test]
fn managed_gc_probe_preflight(){
    let asm=gc_fixture();
    for marker in [".Lfn0:\n",".Lgc_collect:\n",".Lgc_lookup:\n",".Lgc_create:\n","  mov x1,#.Lgc_bytes","  mov x8,#222\n  svc #0","  tbnz x0, #22, .Lstartup_fail",".Lgc_pass_end:\n"] {
        assert_eq!(asm.matches(marker).count(),1,"marker {marker}");
    }
    assert!(gc_probe(&asm,"  brk #0").contains(".Lfn0:\n  brk #0"));
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_managed_graph_generation_and_sweep(){
    let asm=gc_fixture();
    let run=|body:&str|run_asm(&gc_probe(&asm,body));
    for h in ["0","2048","2049","4097","-1"] {
        let o=run(&format!("  mov x0,#{h}\n  bl .Lgc_lookup\n  brk #0"));
        assert_eq!(o.status.code(),Some(99),"handle {h}");
    }
    assert_eq!(run("  mov x0,#64\n  bl .Lgc_root_addr\n  brk #0").status.code(),Some(99));
    let reuse=r#"  mov x0,#0
  mov x1,#7
  bl .Lgc_create
  mov x0,#0
  bl .Lgc_clear
  bl .Lgc_collect
  mov x0,#0
  mov x1,#8
  bl .Lgc_create
"#;
    assert_eq!(run(&format!("{reuse}  mov x0,#2049\n  bl .Lgc_lookup\n  brk #0")).status.code(),Some(99));
    let base="  adrp x19,.Lgc_base\n  add x19,x19,:lo12:.Lgc_base\n  ldr x19,[x19]\n";
    assert_eq!(run(&format!("{reuse}{base}  mov x9,#2049\n  str x9,[x19,#32]\n  bl .Lgc_collect\n  brk #0")).status.code(),Some(99));
    for (offset,value) in [(0,"-1"),(8,"2"),(16,"1"),(48,"1")] {
        assert_eq!(run(&format!("{base}  mov x9,#{value}\n  str x9,[x19,#{offset}]\n  bl .Lgc_collect\n  brk #0")).status.code(),Some(99));
    }
    // Retire generation max rather than wrap; next allocation uses cell 2.
    let retired=format!("{base}  mov x9,#0x1fffffffffffff\n  str x9,[x19]\n  mov x0,#0\n  mov x1,#42\n  bl .Lgc_create\n  mov x0,#0\n  bl .Lgc_root_handle\n  cmp x0,#2050\n  b.ne .Lgc_invalid\n  mov x0,#0\n  b .Lexit");
    assert_eq!(run(&retired).status.code(),Some(0));
    // All vacant cells at saturated generation must fail even after pressure.
    let all_retired=format!("{base}  mov x9,#0\n  mov x10,#0x1fffffffffffff\n1:\n  add x11,x19,x9,lsl #6\n  str x10,[x11]\n  add x9,x9,#1\n  cmp x9,#64\n  b.lo 1b\n  mov x0,#0\n  mov x1,#1\n  bl .Lgc_create\n  brk #0");
    assert_eq!(run(&all_retired).status.code(),Some(100));
    // Actual cycle creation and graph sweep; full two-cell state checked
    // after roots disappear, generation stays, all other qwords zero.
    let cycle=format!(r#"  mov x0,#0
  mov x1,#7
  bl .Lgc_create
  mov x0,#1
  mov x1,#8
  bl .Lgc_create
  mov x0,#0
  mov x1,#1
  bl .Lgc_setLeft
  mov x0,#1
  mov x1,#0
  bl .Lgc_setRight
  mov x0,#0
  bl .Lgc_clear
  mov x0,#1
  bl .Lgc_clear
  bl .Lgc_collect
{base}  mov x20,#2
2:
  ldr x9,[x19]
  cmp x9,#1
  b.ne .Lgc_invalid
  mov x21,#8
3:
  ldr x9,[x19,x21]
  cbnz x9,.Lgc_invalid
  add x21,x21,#8
  cmp x21,#64
  b.lo 3b
  add x19,x19,#64
  subs x20,x20,#1
  b.ne 2b
  mov x0,#0
  b .Lexit
"#);
    assert_eq!(run(&cycle).status.code(),Some(0));
    // Test-only impossible repeated "progress" cannot bypass N+1 budget.
    let marker=".Lgc_pass_end:\n";
    assert_eq!(asm.matches(marker).count(),1);
    assert_eq!(run_asm(&asm.replace(marker,&format!("{marker}  mov x21,#1\n"))).status.code(),Some(99));
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_managed_graph_startup_and_no_vm_authority(){
    let asm=gc_fixture();
    for nr in [56,63,64,92,198,203,214,215,216,221,222,226,233,283]{
        let probe=gc_probe(&asm,&format!("  mov x0,xzr\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n  brk #0"));
        assert_eq!(run_asm(&probe).status.signal(),Some(31),"syscall {nr}");
    }
    let mmap="  mov x1,#.Lgc_bytes";assert_eq!(asm.matches(mmap).count(),1);
    assert_eq!(run_asm(&asm.replace(mmap,"  mov x1,xzr")).status.code(),Some(125));
    let personality="  mov x8, #92\n  svc #0";assert_eq!(asm.matches(personality).count(),1);
    assert_eq!(run_asm(&asm.replace(personality,"  mov x8, #4095\n  svc #0")).status.code(),Some(125));
    let nx="  tbnz x0, #22, .Lstartup_fail";assert_eq!(asm.matches(nx).count(),1);
    assert_eq!(run_asm(&asm.replace(nx,&format!("  orr x0,x0,#0x400000\n{nx}"))).status.code(),Some(125));
}

fn typed_gc_fixture()->String{
    let m=xeo_compiler::manifest::Manifest::parse("[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.gc]\npages=1\n").unwrap();
    let p=xeo_compiler::check_with_manifest("import std.gc import std.io type A=distinct UInt8 type B=distinct UInt8 fn main(){let a:Gc<A>=gc.node(A(7)) let b:Gc<B>=gc.node(B(8)) let flag:Gc<Bool>=gc.node(true) let s:Gc<Int8>=gc.node(Int8(-128)) let u:Gc<UInt8>=gc.node(UInt8(255)) let other:Gc<A>=a gc.collect() io.println(unwrap(gc.value(other))) io.println(unwrap(gc.value(b))) io.println(gc.value(flag)) io.println(gc.value(s)) io.println(gc.value(u))}",Some(&m)).unwrap();
    assert_eq!(p.gc_layout.as_ref().unwrap().roots[..6],[1,2,3,4,5,1]);
    aarch64::generate(&p).unwrap()
}
#[test]
fn typed_managed_gc_probe_preflight(){
    let asm=typed_gc_fixture();
    for marker in [".Lfn0:\n",".Lgc_collect:\n",".Lgc_lookup:\n",".Lgc_payload:\n",".Lgc_root_types:\n",".Lgc_descriptors:\n","  mov x1,#.Lgc_bytes","  mov x8,#222\n  svc #0",".Lgc_pass_end:\n"]{
        assert_eq!(asm.matches(marker).count(),1,"marker {marker}");
    }
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_typed_managed_graph_tag_payload_and_sweep(){
    let asm=typed_gc_fixture();
    let raw=run_asm(&asm);assert_eq!(raw.status.code(),Some(0));assert_eq!(raw.stdout,b"7\n8\ntrue\n-128\n255\n");
    let run=|body:&str|run_asm(&gc_probe(&asm,body));
    for (root,tag,payload) in [(0,2,"7"),(2,3,"2"),(3,4,"128"),(4,5,"256"),(63,1,"7"),(0,0,"7"),(0,17,"7")]{
        let o=run(&format!("  mov x0,#{root}\n  mov x1,#{payload}\n  mov x2,#{tag}\n  bl .Lgc_create\n  brk #0"));
        assert_eq!(o.status.code(),Some(99),"root {root} tag {tag} value {payload}");
    }
    let setup="  mov x0,#0\n  mov x1,#7\n  mov x2,#1\n  bl .Lgc_create\n  mov x0,#1\n  mov x1,#8\n  mov x2,#2\n  bl .Lgc_create\n";
    for op in ["  mov x0,#0\n  mov x1,#1\n  bl .Lgc_alias","  mov x0,#0\n  mov x1,#1\n  bl .Lgc_setLeft","  mov x0,#0\n  mov x1,#2\n  bl .Lgc_value","  mov x0,#2049\n  mov x1,#2\n  bl .Lgc_lookup"]{
        assert_eq!(run(&format!("{setup}{op}\n  brk #0")).status.code(),Some(99),"{op}");
    }
    let base="  adrp x19,.Lgc_base\n  add x19,x19,:lo12:.Lgc_base\n  ldr x19,[x19]\n";
    for (offset,value) in [(24,"256"),(48,"0"),(48,"2"),(56,"1")]{
        // Wrong but valid tag2 is caught by root seed; invalid payload and
        // reserved bytes are caught even before tracing.
        assert_eq!(run(&format!("{setup}{base}  mov x9,#{value}\n  str x9,[x19,#{offset}]\n  bl .Lgc_collect\n  brk #0")).status.code(),Some(99));
    }
    assert_eq!(run(&format!("{setup}{base}  mov x9,#2050\n  str x9,[x19,#32]\n  bl .Lgc_collect\n  brk #0")).status.code(),Some(99));
    let stale=format!("{setup}  mov x0,#0\n  bl .Lgc_clear\n  bl .Lgc_collect\n  mov x0,#0\n  mov x1,#9\n  mov x2,#1\n  bl .Lgc_create\n  mov x0,#2049\n  mov x1,#1\n  bl .Lgc_lookup\n  brk #0");
    assert_eq!(run(&stale).status.code(),Some(99));
    let cycle=format!(r#"{setup}  mov x0,#5
  mov x1,#9
  mov x2,#1
  bl .Lgc_create
  mov x0,#0
  mov x1,#5
  bl .Lgc_setLeft
  mov x0,#5
  mov x1,#0
  bl .Lgc_setRight
  mov x0,#0
  bl .Lgc_clear
  mov x0,#5
  bl .Lgc_clear
  bl .Lgc_collect
{base}  ldr x9,[x19]
  cmp x9,#1
  b.ne .Lgc_invalid
  ldr x9,[x19,#64+8]
  cmp x9,#1
  b.ne .Lgc_invalid
  ldr x9,[x19,#64+48]
  cmp x9,#2
  b.ne .Lgc_invalid
  mov x20,#8
1:
  ldr x9,[x19,x20]
  cbnz x9,.Lgc_invalid
  add x20,x20,#8
  cmp x20,#64
  b.lo 1b
  add x19,x19,#128
  ldr x9,[x19]
  cmp x9,#1
  b.ne .Lgc_invalid
  mov x20,#8
2:
  ldr x9,[x19,x20]
  cbnz x9,.Lgc_invalid
  add x20,x20,#8
  cmp x20,#64
  b.lo 2b
  mov x0,#0
  b .Lexit
"#);
    assert_eq!(run(&cycle).status.code(),Some(0));
    // Same exact capacity/retirement semantics as untyped, and forced
    // nonterminal mark loop cannot escape the explicit budget.
    let retired=format!("{base}  mov x9,#0x1fffffffffffff\n  str x9,[x19]\n  mov x0,#0\n  mov x1,#42\n  mov x2,#1\n  bl .Lgc_create\n  mov x0,#0\n  bl .Lgc_root_handle\n  cmp x0,#2050\n  b.ne .Lgc_invalid\n  mov x0,#0\n  b .Lexit");
    assert_eq!(run(&retired).status.code(),Some(0));
    let marker=".Lgc_pass_end:\n";assert_eq!(asm.matches(marker).count(),1);
    assert_eq!(run_asm(&asm.replace(marker,&format!("{marker}  mov x21,#1\n"))).status.code(),Some(99));
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_typed_managed_graph_startup_and_denial(){
    let asm=typed_gc_fixture();
    for nr in [56,63,92,198,203,214,215,216,221,222,226,233,283]{
        let probe=gc_probe(&asm,&format!("  mov x0,xzr\n  mov x1,xzr\n  mov x2,xzr\n  mov x3,xzr\n  mov x4,xzr\n  mov x5,xzr\n  mov x8,#{nr}\n  svc #0\n  brk #0"));
        assert_eq!(run_asm(&probe).status.signal(),Some(31),"syscall {nr}");
    }
    let raw="  mov x1,#.Lgc_bytes";assert_eq!(asm.matches(raw).count(),1);
    assert_eq!(run_asm(&asm.replace(raw,"  mov x1,xzr")).status.code(),Some(125));
    let nx="  tbnz x0, #22, .Lstartup_fail";assert_eq!(asm.matches(nx).count(),1);
    assert_eq!(run_asm(&asm.replace(nx,&format!("  orr x0,x0,#0x400000\n{nx}"))).status.code(),Some(125));
}

// Test-only instrumentation of the real transfer path; no source-level
// assembly escape. Check caller move clearing, callee incoming slot
// initialization, and the same returned handle after unrelated cleanup.
fn checked_heap_transfer_fixture()->(String,String,String,String){
    let raw=heap_fixture("import std.heap import std.io fn pass(h:HeapBox<Int>)->HeapBox<Int>{let a=heap.box(2) let b=heap.box(3) let c=heap.box(4) return h} fn main(){let x=heap.box(42) let y=pass(x) io.println(heap.unbox(y))}",1);
    let call="  bl .Lfn0\n";
    assert_eq!(raw.matches(call).count(),1);
    let move_marker="  ldr x0, [x9]\n  str xzr, [x9]\n";
    assert_eq!(raw.matches(move_marker).count(),3);
    let mut checked=raw.replace(move_marker,"  ldr x0, [x9]\n  str xzr, [x9]\n  ldr x10,[x9]\n  cbnz x10,.Ltest_transfer_failure\n");
    let start=checked.find(".Lfn0:\n").unwrap();
    let end=checked.find(".Lfn1:\n").unwrap();
    assert!(start<end);
    let f=&checked[start..end];
    let spill="  str x0, [x9]\n";
    assert!(f.contains(spill));
    let probe=f.replacen(spill,"  ldr x10,[x9]\n  cbnz x10,.Ltest_transfer_failure\n  cmp x0,#129\n  b.ne .Ltest_transfer_failure\n  str x0, [x9]\n",1);
    checked.replace_range(start..end,&probe);
    checked=checked.replace(call,&format!("{call}  cmp x0,#129\n  b.ne .Ltest_transfer_failure\n"));
    checked.push_str("\n.text\n.Ltest_transfer_failure:\n  brk #0\n");
    let invalid=raw.replace(call,&format!("  mov x0,#1\n{call}"));
    let denied=raw.replace(".Lfn0:\n",".Lfn0:\n  mov x8,#222\n  svc #0\n  brk #0\n");
    (raw,checked,invalid,denied)
}
#[test]
fn heap_transfer_kernel_probe_preflight(){
    let (raw,checked,invalid,denied)=checked_heap_transfer_fixture();
    assert_eq!(checked.matches("cbnz x10,.Ltest_transfer_failure").count(),4);
    assert_eq!(checked.matches("cmp x0,#129").count(),2);
    assert_ne!(raw,checked);assert_ne!(raw,invalid);assert_ne!(raw,denied);
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_heap_transfer_callee_ownership_result_and_filter(){
    let (raw,checked,invalid,denied)=checked_heap_transfer_fixture();
    for asm in [&raw,&checked]{
        let r=run_asm(asm);
        assert_eq!(r.status.code(),Some(0));assert_eq!(r.stdout,b"42\n");
    }
    let bad=run_asm(&invalid);
    assert_eq!(bad.status.code(),Some(97));assert!(bad.stdout.is_empty());
    assert_eq!(run_asm(&denied).status.signal(),Some(31));
}

fn heap_access_kernel_fixture()->String{
    heap_fixture("import std.heap import std.io fn main(){var h=heap.box(UInt64(42)) heap.replace(h,43) io.println(heap.peek(h))}",1)
}
const HEAP_ACCESS_SETUP:&str=r#"  sub sp,sp,#16
  mov x9,#7
  str x9,[sp]
  mov x0,sp
  mov x1,#1
  bl .Lheap_allocate
  mov x19,x0
  adrp x20,.Lheap_base
  add x20,x20,:lo12:.Lheap_base
  ldr x20,[x20]"#;
const HEAP_ACCESS_BAD:&[&str]=&[
    "mov x0,#0\n  mov x1,sp\n  mov x2,#1",
    "mov x0,#128\n  mov x1,sp\n  mov x2,#1",
    "mov x0,#133\n  mov x1,sp\n  mov x2,#1",
    "mov x0,#257\n  mov x1,sp\n  mov x2,#1",
    "mov x0,x19\n  mov x1,xzr\n  mov x2,#1",
    "mov x0,x19\n  mov x1,sp\n  mov x2,xzr",
    "mov x0,x19\n  mov x1,sp\n  mov x2,#65",
    "mov x0,x19\n  mov x1,sp\n  mov x2,#2",
    "str xzr,[x20,#8]\n  mov x0,x19\n  mov x1,sp\n  mov x2,#1",
    "mov x9,#65\n  str x9,[x20,#8]\n  mov x0,x19\n  mov x1,sp\n  mov x2,#1",
    "str xzr,[x20]\n  mov x0,x19\n  mov x1,sp\n  mov x2,#1",
    "mov x0,x19\n  add x1,sp,#1\n  mov x2,#1",
    "mov x0,x19\n  mov x1,#-8\n  mov x2,#1",
    "mov x0,x19\n  add x1,x20,#16\n  mov x2,#1",
];
fn heap_access_probes()->Vec<(String,i32)>{
    let raw=heap_access_kernel_fixture();
    let mut out=vec![];
    for helper in [".Lheap_peek",".Lheap_replace"]{
        for bad in HEAP_ACCESS_BAD{
            out.push((heap_inject(&raw,&format!("{HEAP_ACCESS_SETUP}\n  {bad}\n  bl {helper}\n  brk #0")),97));
        }
        let stale=format!("{HEAP_ACCESS_SETUP}\n  mov x0,x19\n  bl .Lheap_release\n  mov x0,sp\n  mov x1,#1\n  bl .Lheap_allocate\n  mov x0,x19\n  mov x1,sp\n  mov x2,#1\n  bl {helper}\n  brk #0");
        out.push((heap_inject(&raw,&stale),97));
    }
    // Deliberately fill the 63 unused qwords, then exercise the real
    // replacement and peek helpers and check the complete header and padding.
    // The positive probe falls through into the real main prologue. Save
    // startup's incoming LR and every callee-saved register used by this
    // test-only body; its helper BLs must not replace main's return address.
    let saved="  stp x19,x20,[sp,#-16]!\n  stp x21,x22,[sp,#-16]!\n  stp x29,x30,[sp,#-16]!";
    let pad=format!("{saved}\n{HEAP_ACCESS_SETUP}\n{}",r#"
  add x21,x20,#24
  mov x22,#63
  mov x9,#-1
.Lprobe_access_dirty:
  str x9,[x21],#8
  subs x22,x22,#1
  b.ne .Lprobe_access_dirty
  mov x9,#99
  str x9,[sp]
  mov x0,x19
  mov x1,sp
  mov x2,#1
  bl .Lheap_replace
  ldp x9,x10,[x20]
  cmp x9,#1
  b.ne .Lheap_invalid
  cmp x10,#1
  b.ne .Lheap_invalid
  ldr x9,[x20,#16]
  cmp x9,#99
  b.ne .Lheap_invalid
  add x21,x20,#24
  mov x22,#63
.Lprobe_access_clean:
  ldr x9,[x21],#8
  cbnz x9,.Lheap_invalid
  subs x22,x22,#1
  b.ne .Lprobe_access_clean
  mov x0,x19
  add x1,sp,#8
  mov x2,#1
  bl .Lheap_peek
  ldr x9,[sp,#8]
  cmp x9,#99
  b.ne .Lheap_invalid
  ldp x9,x10,[x20]
  cmp x9,#1
  b.ne .Lheap_invalid
  cmp x10,#1
  b.ne .Lheap_invalid
  ldr x9,[x20,#16]
  cmp x9,#99
  b.ne .Lheap_invalid
  mov x0,x19
  bl .Lheap_release
  add sp,sp,#16
  ldp x29,x30,[sp],#16
  ldp x21,x22,[sp],#16
  ldp x19,x20,[sp],#16
"#);
    out.push((heap_inject(&raw,&pad),0));
    for tag in [".Lheap_peek:\n",".Lheap_replace:\n"]{
        assert_eq!(raw.matches(tag).count(),1);
        out.push((raw.replace(tag,&format!("{tag}  mov x8,#222\n  svc #0\n  brk #0\n")),-31));
    }
    out
}
#[test]
fn heap_access_kernel_probe_preflight(){
    let raw=heap_access_kernel_fixture();
    for marker in [".Lheap_peek:\n",".Lheap_replace:\n",".Lheap_access_validate:\n","  bl .Lheap_peek\n","  bl .Lheap_replace\n"] {
        assert_eq!(raw.matches(marker).count(),1);
    }
    let probes=heap_access_probes();
    assert_eq!(probes.len(),33);
    assert!(probes.iter().all(|(asm,_)|asm!=&raw));
    let (pad,expected)=&probes[30];
    assert_eq!(*expected,0);
    assert_eq!(pad.matches(".Lfn0:\n  stp x19,x20,[sp,#-16]!\n  stp x21,x22,[sp,#-16]!\n  stp x29,x30,[sp,#-16]!\n").count(),1);
    assert_eq!(pad.matches("  bl .Lheap_release\n  add sp,sp,#16\n  ldp x29,x30,[sp],#16\n  ldp x21,x22,[sp],#16\n  ldp x19,x20,[sp],#16\n").count(),1);
}
#[test]
#[cfg_attr(not(all(target_os="linux",target_arch="aarch64",target_endian="little")),ignore="requires real Linux AArch64 kernel")]
fn real_kernel_heap_access_exact_copies_header_padding_and_filter(){
    let raw=run_asm(&heap_access_kernel_fixture());
    assert_eq!(raw.status.code(),Some(0));assert_eq!(raw.stdout,b"43\n");
    for (i,(asm,expected)) in heap_access_probes().iter().enumerate(){
        let r=run_asm(asm);
        if *expected<0{assert_eq!(r.status.signal(),Some(-expected),"probe{i}: {r:?}");}
        else{assert_eq!(r.status.code(),Some(*expected),"probe{i}: signal={:?}, output={r:?}",r.status.signal());}
        if *expected==0{assert_eq!(r.stdout,b"43\n","probe{i}");}
        else{assert!(r.stdout.is_empty(),"probe{i}");}
    }
}
