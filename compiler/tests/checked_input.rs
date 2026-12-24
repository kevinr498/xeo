use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
const SOURCE: &str = include_str!("../../examples/checked_stdin/main.xeo");
const POLICY: &str = include_str!("../../examples/checked_stdin/xeo.toml");
fn manifest() -> Manifest {
    Manifest::parse(POLICY).unwrap()
}
#[test]
fn explicit_token_gate_and_closed_typed_result() {
    let m = manifest();
    let (ir, asm) = assembly_with_manifest(SOURCE, Some(&m)).unwrap();
    assert!(ir.input_decimal && ir.stdout);
    assert_eq!(ir.functions.len(), 3);
    assert!(asm.contains(".Linput_validate:"));
    assert!(!asm.contains("input.readDecimal"));
    assert!(check_with_manifest(SOURCE, None).is_err());
    for s in [
        SOURCE.replace("import std.input", ""),
        SOURCE.replace("let raw:", "var raw:"),
        SOURCE.replace("Untrusted<DecimalLine>", "Untrusted<UInt64>"),
        SOURCE.replace("input.readDecimal()", "input.readDecimal(UInt64(1))"),
        SOURCE.replace("let parsed =", "var parsed ="),
        SOURCE.replace(
            "input.validateUInt64(raw)",
            "input.validateUInt64(UInt64(0))",
        ),
        SOURCE.replace("let parsed =", "io.println(raw) let parsed ="),
        SOURCE.replace("let parsed =", "let alias=raw let parsed ="),
        SOURCE.replace("let parsed =", "if true {} let parsed ="),
        SOURCE.replace("match parsed", "match raw"),
        SOURCE.replace("match parsed", "let alias=parsed match parsed"),
        SOURCE.replace("io.println(n)", "io.println(raw)"),
        SOURCE.replace("io.println(n)", "io.println(input.validateUInt64(raw))"),
        SOURCE.replace("io.println(n)", "let raw=UInt64(1)"),
        SOURCE.replace("io.println(n)", "let parsed=UInt64(1)"),
        SOURCE.replace("io.println(n)", "let x=&n"),
        SOURCE.replace("io.println(n)", "let x=allocate(n)"),
        SOURCE.replace("io.println(n)", "let e=InputError.Empty()"),
        SOURCE.replace(
            "io.println(n)",
            "let y=Result<UInt64,InputError>.Ok(value:n)",
        ),
        SOURCE.replace("Err(error) => {", "Some(error) => {"),
        SOURCE.replace(
            "MissingTerminator => { io.println(\"MissingTerminator\") }",
            "",
        ),
        SOURCE.replace("Ok(n) => { io.println(n) }", ""),
        format!("import std.heap {SOURCE}"),
        format!("import std.gc {SOURCE}"),
        format!("import std.net {SOURCE}"),
        format!("type Foo=distinct UInt64 {SOURCE}"),
        format!("{SOURCE} fn extra(){{}}"),
    ] {
        assert!(check_with_manifest(&s, Some(&m)).is_err(), "accepted: {s}");
    }
    let no_stdout = Manifest::parse(
        "[security]\ndefault=\"deny\"\n[input.stdin]\nformat=\"uint64-decimal-line-v1\"",
    )
    .unwrap();
    assert!(check_with_manifest(SOURCE, Some(&no_stdout)).is_err());
    let source="import std.input fn main(){let raw:Untrusted<DecimalLine>=input.readDecimal() let parsed:Result<UInt64,InputError>=input.validateUInt64(raw) match parsed{Ok(n)=>{let a=n+UInt64(1)} Err(e)=>{}}}";
    let (i, a) = assembly_with_manifest(source, Some(&no_stdout)).unwrap();
    assert!(i.input_decimal && !i.stdout && !a.contains(".Lio_write:"));
    let (i, a) = assembly_with_manifest("fn main(){}", Some(&m)).unwrap();
    assert!(!i.input_decimal && !a.contains(".Linput_read:"));
    for extra in [
        "[input.stdin]",
        "[input.stdin]\nformat=\"uint32-decimal-line-v1\"",
        "[input.stdin]\nformat=\"uint64-decimal-line-v1\"\nextra=true",
        "[input.stdin]\nformat=\"uint64-decimal-line-v1\"\nformat=\"uint64-decimal-line-v1\"",
        "[input.stdin]\nformat=\"uint64-decimal-line-v1\"\n[memory.heap]\npages=1",
    ] {
        assert!(
            Manifest::parse(&format!("[security]\ndefault=\"deny\"\n{extra}")).is_err(),
            "{extra}"
        );
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::{Seek, SeekFrom},
        os::{
            fd::OwnedFd,
            unix::{fs::OpenOptionsExt, net::UnixStream, process::ExitStatusExt},
        },
        path::PathBuf,
        process::{Command, Output, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "xeo-input-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn code() -> String {
        assembly_with_manifest(SOURCE, Some(&manifest())).unwrap().1
    }
    fn compile(asm: &str) -> (Temp, PathBuf) {
        let d = Temp::new();
        let a = d.0.join("a.s");
        let o = d.0.join("a.o");
        let x = d.0.join("app");
        fs::write(&a, asm).unwrap();
        let a = Command::new("as")
            .arg("--64")
            .arg("-o")
            .arg(&o)
            .arg(&a)
            .output()
            .unwrap();
        assert!(a.status.success(), "{a:?}");
        let l = Command::new("ld")
            .args([
                "-m",
                "elf_x86_64",
                "--build-id=none",
                "-static",
                "-z",
                "noexecstack",
                "-s",
                "-o",
            ])
            .arg(&x)
            .arg(&o)
            .output()
            .unwrap();
        assert!(l.status.success(), "{l:?}");
        (d, x)
    }
    fn run(x: &PathBuf, f: impl Into<Stdio>) -> Output {
        Command::new(x).stdin(f).output().unwrap()
    }
    fn data(d: &Temp, bytes: &[u8]) -> File {
        let p = d.0.join("synthetic");
        fs::write(&p, bytes).unwrap();
        File::open(p).unwrap()
    }
    fn success(o: Output, expected: &str) {
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        assert_eq!(o.stdout, format!("{expected}\n").as_bytes());
        assert!(o.stderr.is_empty());
    }
    #[test]
    fn actual_decimal_result_and_exact_current_offset() {
        let (d, x) = compile(&code());
        for (bytes, want) in [
            (b"0\n".as_slice(), "0"),
            (b"42\n", "42"),
            (b"18446744073709551615\n", "18446744073709551615"),
            (b"18446744073709551616\n", "Overflow"),
            (b"99999999999999999999\n", "Overflow"),
            (b"", "Empty"),
            (b"\n", "Empty"),
            (b"9", "MissingTerminator"),
            (b"ab", "MissingTerminator"),
            (b"00\n", "Malformed"),
            (b"012\n", "Malformed"),
            (b"-1\n", "Malformed"),
            (b"+1\n", "Malformed"),
            (b"1\r\n", "Malformed"),
            (b" 1\n", "Malformed"),
            (b"1\x00\n", "Malformed"),
            (b"\xef\xbc\x94\n", "Malformed"),
            (b"1\n2", "Trailing"),
            (b"\n\n", "Trailing"),
            (b"999999999999999999999\n", "TooLong"),
            (b"9999999999999999999999", "TooLong"),
            (b"999999999999999999999\nX", "TooLong"),
            (b"18446744073709551616\nX", "Trailing"),
        ] {
            success(run(&x, data(&d, bytes)), want);
        }
        for n in [1, 2, 9, 10, 255, 65535, 1 << 32, u64::MAX / 2, u64::MAX - 1] {
            success(
                run(&x, data(&d, format!("{n}\n").as_bytes())),
                &n.to_string(),
            );
        }
        let mut f = data(&d, b"skip42\n");
        f.seek(SeekFrom::Start(4)).unwrap();
        success(run(&x, f), "42");
        let mut f = data(&d, b"999999999999999999999999999999999999999999");
        success(run(&x, f.try_clone().unwrap()), "TooLong");
        assert_eq!(f.stream_position().unwrap_or_default(), 22);
    }
    #[test]
    fn actual_startup_denies_other_fds_and_unsafe_modes() {
        let (d, x) = compile(&code());
        let p = d.0.join("synthetic");
        fs::write(&p, b"42\n").unwrap();
        for f in [
            OpenOptions::new().read(true).write(true).open(&p).unwrap(),
            OpenOptions::new().write(true).open(&p).unwrap(),
            OpenOptions::new()
                .read(true)
                .custom_flags(0x200000)
                .open(&p)
                .unwrap(),
            OpenOptions::new()
                .read(true)
                .custom_flags(0x4000)
                .open(&p)
                .unwrap(),
            File::open(&d.0).unwrap(),
            File::open("/dev/null").unwrap(),
        ] {
            let o = run(&x, f);
            assert_eq!(o.status.code(), Some(125), "{o:?}");
            assert!(o.stdout.is_empty());
        }
        for f in [
            Stdio::piped(),
            Stdio::from(OwnedFd::from(UnixStream::pair().unwrap().0)),
        ] {
            let o = run(&x, f);
            assert_eq!(o.status.code(), Some(125), "{o:?}");
            assert!(o.stdout.is_empty());
        }
        let o = Command::new("sh")
            .args(["-c", "exec 0<&-; exec \"$1\"", "sh"])
            .arg(&x)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(125));
        assert!(o.stdout.is_empty());
        for bad in ["  mov rax, -1\n", "  mov eax, 0x0400000\n"] {
            let asm = code();
            let head = "  mov eax, 135\n  mov edi, -1\n  syscall\n";
            assert_eq!(asm.matches(head).count(), 1);
            let (_t, p) = compile(&asm.replacen(head, &format!("{head}{bad}"), 1));
            let o = run(&p, data(&d, b"42\n"));
            assert_eq!(o.status.code(), Some(125));
            assert!(o.stdout.is_empty());
        }
    }
    fn probe(asm: &str, body: &str) -> String {
        let marker = "  call .Lfn0\n";
        assert!(asm.contains(marker));
        asm.replacen(marker, &format!("{body}\n{marker}"), 1)
    }
    #[test]
    fn actual_seccomp_exact_read_args_and_denied_authority() {
        let asm = code();
        let d = Temp::new();
        for instructions in [
            "xor eax,eax\n mov edi,1\n lea rsi,[rip+.Linput_byte]\n mov edx,1",
            "xor eax,eax\n mov rdi,0x100000000\n lea rsi,[rip+.Linput_byte]\n mov edx,1",
            "xor eax,eax\n xor edi,edi\n lea rsi,[rip+.Linput_byte+1]\n mov edx,1",
            "xor eax,eax\n xor edi,edi\n lea rsi,[rip+.Linput_byte]\n mov rbx,0x100000000\n add rsi,rbx\n mov edx,1",
            "xor eax,eax\n xor edi,edi\n lea rsi,[rip+.Linput_byte]\n xor edx,edx",
            "xor eax,eax\n xor edi,edi\n lea rsi,[rip+.Linput_byte]\n mov edx,2",
            "xor eax,eax\n xor edi,edi\n lea rsi,[rip+.Linput_byte]\n mov rdx,0x100000001",
            "mov eax,8\n xor edi,edi", "mov eax,2\n xor edi,edi", "mov eax,257\n xor edi,edi", "mov eax,9\n xor edi,edi","mov eax,10\n xor edi,edi","mov eax,12\n xor edi,edi","mov eax,59\n xor edi,edi","mov eax,135\n xor edi,edi",
        ]{
            let (_t,p)=compile(&probe(&asm,&format!("{instructions}\n syscall")));
            let o=run(&p,data(&d,b"42\n"));assert_eq!(o.status.signal(),Some(31),"{instructions}: {o:?}");assert!(o.stdout.is_empty());
        }
    }
    #[test]
    fn private_state_exact_result_and_clearing() {
        let asm = code();
        let d = Temp::new();
        for body in ["call .Linput_read\n call .Linput_read","sub rsp,16\n mov rdi,rsp\n call .Linput_validate","call .Linput_read\n mov QWORD PTR [rip+.Linput_length],23\n sub rsp,16\n mov rdi,rsp\n call .Linput_validate","call .Linput_read\n mov QWORD PTR [rip+.Linput_io],2\n sub rsp,16\n mov rdi,rsp\n call .Linput_validate","call .Linput_read\n sub rsp,16\n mov rdi,rsp\n call .Linput_validate\n mov rdi,rsp\n call .Linput_validate"]{
            let (_t,p)=compile(&probe(&asm,body));let o=run(&p,data(&d,b"42\n"));assert_eq!(o.status.code(),Some(102),"{body}: {o:?}");assert!(o.stdout.is_empty());
        }
        for (bytes, tag, value) in [
            (b"42\n".as_slice(), 0, 42),
            (b"\n", 1, 1),
            (b"18446744073709551616\n", 1, 3),
        ] {
            let body=format!("call .Linput_read\n sub rsp,16\n mov rdi,rsp\n call .Linput_validate\n cmp QWORD PTR [rsp],{tag}\n jne .Linput_integrity\n cmp QWORD PTR [rsp+8],{value}\n jne .Linput_integrity\n cmp QWORD PTR [rip+.Linput_state],2\n jne .Linput_integrity\n cmp QWORD PTR [rip+.Linput_length],0\n jne .Linput_integrity\n cmp QWORD PTR [rip+.Linput_io],0\n jne .Linput_integrity\n lea rsi,[rip+.Linput_data]\n mov ecx,23\n .Ltest_clear:\n cmp BYTE PTR [rsi],0\n jne .Linput_integrity\n inc rsi\n loop .Ltest_clear\n xor edi,edi\n jmp .Lexit");
            let (_t, p) = compile(&probe(&asm, &body));
            let o = run(&p, data(&d, bytes));
            assert_eq!(o.status.code(), Some(0), "{o:?}");
            assert!(o.stdout.is_empty());
        }
        // A forced read syscall error is a test-only native branch probe, not
        // a claim of observed real disk failure.
        let marker = "  syscall\n  test rax,rax\n  je .Linput_read_done";
        assert_eq!(asm.matches(marker).count(), 1);
        let (_t, p) = compile(&asm.replacen(
            marker,
            "  syscall\n  mov rax,-4\n  test rax,rax\n  je .Linput_read_done",
            1,
        ));
        success(run(&p, data(&d, b"42\n")), "Io");
    }
}
