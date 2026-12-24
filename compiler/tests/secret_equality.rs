use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
const SOURCE: &str = include_str!("../../examples/secret_equality/main.xeo");
const POLICY: &str = include_str!("../../examples/secret_equality/xeo.toml");
fn manifest() -> Manifest {
    Manifest::parse(POLICY).unwrap()
}
#[test]
fn exact_secret_tokens_and_one_typed_explicit_disclosure() {
    let m = manifest();
    let (ir, asm) = assembly_with_manifest(SOURCE, Some(&m)).unwrap();
    assert!(ir.secret_equal && ir.stdout && !ir.input_decimal);
    assert_eq!(ir.functions.len(), 4);
    assert!(asm.contains(".Lsecret_equal_loop:"));
    assert!(!asm.contains("secret.readCandidate"));
    assert!(check_with_manifest(SOURCE, None).is_err());
    for s in [
        SOURCE.replace("import std.secret", ""),
        SOURCE.replace("let candidate:", "var candidate:"),
        SOURCE.replace("Secret<Bytes32>", "Secret<UInt64>"),
        SOURCE.replace("secret.readCandidate()", "secret.readExpected()"),
        SOURCE.replace("secret.readExpected()", "secret.readCandidate()"),
        SOURCE.replace("let expected:", "var expected:"),
        SOURCE.replace("let expected:", "let candidate:"),
        SOURCE.replace("let expected:", "let copy=candidate let expected:"),
        SOURCE.replace("let expected:", "io.println(candidate) let expected:"),
        SOURCE.replace("let comparison =", "var comparison ="),
        SOURCE.replace("candidate, expected", "expected, candidate"),
        SOURCE.replace("candidate, expected", "candidate, candidate"),
        SOURCE.replace("let comparison =", "if true {} let comparison ="),
        SOURCE.replace(
            "let comparison =",
            "let c=secret.discloseEqual(candidate,expected) let comparison =",
        ),
        SOURCE.replace("match comparison", "let c=comparison match comparison"),
        SOURCE.replace("match comparison", "match expected"),
        SOURCE.replace("io.println(equal)", "io.println(candidate)"),
        SOURCE.replace("io.println(equal)", "io.println(expected)"),
        SOURCE.replace(
            "io.println(equal)",
            "io.println(secret.discloseEqual(candidate,expected))",
        ),
        SOURCE.replace("io.println(equal)", "let c=UInt64(candidate)"),
        SOURCE.replace("io.println(equal)", "let c=&candidate"),
        SOURCE.replace("io.println(equal)", "let c=expected[0]"),
        SOURCE.replace("io.println(equal)", "let c=Secret.Bytes32()"),
        SOURCE.replace("io.println(equal)", "let e=SecretInputError.InvalidInput()"),
        SOURCE.replace(
            "io.println(equal)",
            "let c=Result<Bool,SecretInputError>.Ok(value:true)",
        ),
        SOURCE.replace("io.println(equal)", "let candidate=UInt64(1)"),
        SOURCE.replace("io.println(equal)", "let expected=UInt64(1)"),
        SOURCE.replace("io.println(equal)", "let comparison=UInt64(1)"),
        SOURCE.replace("Ok(equal) => { io.println(equal) }", ""),
        SOURCE.replace("InvalidInput => { io.println(\"InvalidInput\") }", ""),
        format!("import std.input {SOURCE}"),
        format!("import std.heap {SOURCE}"),
        format!("import std.gc {SOURCE}"),
        format!("import std.net {SOURCE}"),
        format!("{SOURCE} fn other(){{}}"),
    ] {
        assert!(check_with_manifest(&s, Some(&m)).is_err(), "accepted: {s}");
    }
    let no_stdout = Manifest::parse(
        "[security]\ndefault=\"deny\"\n[secret.compare]\nformat=\"fixed32-equality-v1\"",
    )
    .unwrap();
    assert!(check_with_manifest(SOURCE, Some(&no_stdout)).is_err());
    let silent="import std.secret fn main(){let a:Secret<Bytes32>=secret.readCandidate() let b:Secret<Bytes32>=secret.readExpected() let c:Result<Bool,SecretInputError>=secret.discloseEqual(a,b) match c{Ok(equal)=>{let answer=equal} Err(error)=>{}}}";
    let (i, a) = assembly_with_manifest(silent, Some(&no_stdout)).unwrap();
    assert!(i.secret_equal && !i.stdout && !a.contains(".Lio_write:"));
    let (i, a) = assembly_with_manifest("fn main(){}", Some(&m)).unwrap();
    assert!(!i.secret_equal && !a.contains(".Lsecret_candidate:"));
    for more in ["[secret.compare]","[secret.compare]\nformat=\"unsafe\"","[secret.compare]\nformat=\"fixed32-equality-v1\"\nformat=\"fixed32-equality-v1\"","[secret.compare]\nformat=\"fixed32-equality-v1\"\nallow_export=true","[secret.compare]\nformat=\"fixed32-equality-v1\"\n[input.stdin]\nformat=\"uint64-decimal-line-v1\"","[secret.compare]\nformat=\"fixed32-equality-v1\"\n[memory.gc]\npages=1"]{
        assert!(Manifest::parse(&format!("[security]\ndefault=\"deny\"\n{more}")).is_err(),"{more}");
    }
}
#[test]
fn compiler_owned_secret_marker_cannot_be_redefined_in_ordinary_or_db_source() {
    for source in [
        "type Secret=distinct UInt64 fn main(){}",
        "struct Secret<T>{value:T} fn main(){}",
        "enum Secret{No} fn main(){}",
        "fn Secret(v:UInt64)->UInt64{return v} fn main(){let x=Secret(UInt64(0))}",
        "fn f<Secret>(v:Secret)->Secret{return v} fn main(){}",
        "fn main(){let Secret=UInt64(1)}",
        "fn main(){let x:Secret<UInt64>=UInt64(1)}",
        "import std.secret; import std.input; fn main(){let x:Secret<UInt64>=UInt64(0)}",
    ] {
        let e = xeo_compiler::check(source).unwrap_err();
        assert_eq!(e.code, "SECRET-001", "{source}: {e:?}");
    }
    for source in [
        "import std.db type Secret=distinct UInt64",
        "import std.db import std.secret type Secret=distinct UInt64",
    ] {
        let e = xeo_compiler::db::parse_schema(source).unwrap_err();
        assert_eq!(e.code, "SECRET-001", "{source}: {e:?}");
    }
    assert!(xeo_compiler::check("import std.io type Bytes32=distinct UInt64 type SecretInputError=distinct UInt8 struct SecretLike{v:UInt64} fn main(){io.println(\"Secret\") let secret=Bytes32(1) let e=SecretInputError(0)}").is_ok());
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::{Seek, SeekFrom},
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::{
                fs::OpenOptionsExt,
                net::UnixStream,
                process::{CommandExt, ExitStatusExt},
            },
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
                "xeo-secret-{}-{}",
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
    extern "C" {
        fn dup2(old: i32, new: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        fn close(fd: i32) -> i32;
    }
    // Test fixture only: explicit fd3 transfer after stdio setup, no runtime authority.
    fn run(
        x: &PathBuf,
        candidate: impl Into<Stdio>,
        expected: Option<File>,
        close_candidate: bool,
    ) -> Output {
        let fd = expected.as_ref().map(AsRawFd::as_raw_fd);
        let mut cmd = Command::new(x);
        cmd.stdin(candidate);
        // SAFETY: child pre_exec calls only async-signal-safe fd operations, and
        // owned expected descriptor stays live in parent until output returns.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(f) = fd {
                    if dup2(f, 3) < 0 || fcntl(3, 2, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else {
                    close(3);
                }
                if close_candidate {
                    close(0);
                }
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        drop(expected);
        out
    }
    fn data(d: &Temp, name: &str, bytes: &[u8]) -> File {
        let p = d.0.join(name);
        fs::write(&p, bytes).unwrap();
        File::open(p).unwrap()
    }
    fn pair(x: &PathBuf, d: &Temp, a: &[u8], b: &[u8]) -> Output {
        run(x, data(d, "a", a), Some(data(d, "b", b)), false)
    }
    fn success(out: Output, want: &str) {
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert_eq!(out.stdout, format!("{want}\n").as_bytes());
        assert!(out.stderr.is_empty());
    }
    #[test]
    fn actual_binary_inputs_exact_cardinality_and_offsets() {
        let (d, x) = compile(&code());
        let a: Vec<u8> = (0..32).map(|i| (i * 193) as u8).collect();
        success(pair(&x, &d, &a, &a), "true");
        success(pair(&x, &d, &[0; 32], &[0; 32]), "true");
        success(pair(&x, &d, &[255; 32], &[255; 32]), "true");
        for i in 0..32 {
            let mut b = a.clone();
            b[i] ^= 1;
            success(pair(&x, &d, &a, &b), "false");
        }
        success(pair(&x, &d, &[0; 32], &[255; 32]), "false");
        for size in [0, 1, 15, 31, 33, 34, 1000] {
            let bad = vec![0x53; size];
            success(pair(&x, &d, &bad, &a), "InvalidInput");
            success(pair(&x, &d, &a, &bad), "InvalidInput");
            success(pair(&x, &d, &bad, &bad), "InvalidInput");
        }
        let mut c = data(&d, "a", &[b"prefix".as_slice(), &a].concat());
        c.seek(SeekFrom::Start(6)).unwrap();
        let mut e = data(&d, "b", &[b"different prefix".as_slice(), &a].concat());
        e.seek(SeekFrom::Start(16)).unwrap();
        success(run(&x, c, Some(e), false), "true");
        let mut long = data(&d, "a", &[3; 100]);
        let mut e = data(&d, "b", &[7; 100]);
        success(
            run(
                &x,
                long.try_clone().unwrap(),
                Some(e.try_clone().unwrap()),
                false,
            ),
            "InvalidInput",
        );
        assert_eq!(long.stream_position().unwrap(), 33);
        assert_eq!(e.stream_position().unwrap(), 33);
        let f = data(&d, "alias", &a);
        success(
            run(&x, f.try_clone().unwrap(), Some(f), false),
            "InvalidInput",
        );
    }
    #[test]
    fn actual_startup_rejects_both_wrong_descriptor_kinds_and_flags() {
        let (d, x) = compile(&code());
        let p = d.0.join("synthetic");
        fs::write(&p, [3; 32]).unwrap();
        let bad = || {
            vec![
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
                File::from(OwnedFd::from(UnixStream::pair().unwrap().0)),
            ]
        };
        let fail = |o: Output| {
            assert_eq!(o.status.code(), Some(125), "{o:?}");
            assert!(o.stdout.is_empty());
        };
        for f in bad() {
            fail(run(&x, f, Some(File::open(&p).unwrap()), false));
        }
        for f in bad() {
            fail(run(&x, File::open(&p).unwrap(), Some(f), false));
        }
        fail(run(
            &x,
            Stdio::piped(),
            Some(File::open(&p).unwrap()),
            false,
        ));
        fail(run(&x, File::open(&p).unwrap(), None, false));
        fail(run(
            &x,
            File::open(&p).unwrap(),
            Some(File::open(&p).unwrap()),
            true,
        ));
        // Named FIFO read-only NONBLOCK can be opened without a writer.
        let fifo = d.0.join("fifo");
        assert!(Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        for first in [true, false] {
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(0x800)
                .open(&fifo)
                .unwrap();
            if first {
                fail(run(&x, f, Some(File::open(&p).unwrap()), false));
            } else {
                fail(run(&x, File::open(&p).unwrap(), Some(f), false));
            }
        }
        let asm = code();
        let mark = "  mov eax, 135\n  mov edi, -1\n  syscall\n";
        assert_eq!(asm.matches(mark).count(), 1);
        for word in ["  mov rax,-1\n", "  mov eax,0x0400000\n"] {
            let (_t, x) = compile(&asm.replacen(mark, &format!("{mark}{word}"), 1));
            fail(pair(&x, &d, &[0; 32], &[0; 32]));
        }
    }
    #[test]
    fn actual_nondumpable_gate_and_both_forced_failures_precede_reads() {
        let asm = code();
        let d = Temp::new();
        // Unmodified native run must pass actual SET_DUMPABLE then GET=0
        // gate, both independently enforced before descriptor checks.
        let (_t, x) = compile(&asm);
        success(pair(&x, &d, &[2; 32], &[2; 32]), "true");
        for (option, forced) in [(4, "  mov rax, -1\n"), (3, "  mov eax, 1\n")] {
            let mark=format!("  mov eax, 157\n  mov edi, {option}\n  xor esi, esi\n  xor edx, edx\n  xor r10d, r10d\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n");
            assert_eq!(asm.matches(&mark).count(), 1);
            let (_t, x) = compile(&asm.replacen(&mark, &format!("{mark}{forced}"), 1));
            let mut a = data(&d, "a", &[2; 32]);
            let mut b = data(&d, "b", &[2; 32]);
            let o = run(
                &x,
                a.try_clone().unwrap(),
                Some(b.try_clone().unwrap()),
                false,
            );
            assert_eq!(o.status.code(), Some(125), "{o:?}");
            assert!(o.stdout.is_empty());
            assert_eq!(a.stream_position().unwrap(), 0);
            assert_eq!(b.stream_position().unwrap(), 0);
        }
    }
    fn probe(asm: &str, body: &str) -> String {
        let mark = "  call .Lfn0\n";
        assert!(asm.contains(mark));
        asm.replacen(mark, &format!("{body}\n{mark}"), 1)
    }
    #[test]
    fn kernel_filter_denies_cross_pairs_high_words_counts_and_other_authority() {
        let asm = code();
        let d = Temp::new();
        for (fd, ptr) in [
            (0, ".Lsecret_expected_byte"),
            (3, ".Lsecret_candidate_byte"),
            (1, ".Lsecret_candidate_byte"),
            (2, ".Lsecret_expected_byte"),
            (4, ".Lsecret_expected_byte"),
        ] {
            let body =
                format!("xor eax,eax\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov edx,1\n syscall");
            let (_t, x) = compile(&probe(&asm, &body));
            let o = pair(&x, &d, &[0; 32], &[0; 32]);
            assert_eq!(o.status.signal(), Some(31), "{body}: {o:?}");
            assert!(o.stdout.is_empty());
        }
        for (fd, ptr) in [
            (0, ".Lsecret_candidate_byte"),
            (3, ".Lsecret_expected_byte"),
        ] {
            for body in [
                format!("xor eax,eax\n mov rdi,{}\n lea rsi,[rip+{ptr}]\n mov edx,1",0x100000000u64+fd),
                format!("xor eax,eax\n mov edi,{fd}\n lea rsi,[rip+{ptr}+1]\n mov edx,1"),
                format!("xor eax,eax\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov rbx,0x100000000\n add rsi,rbx\n mov edx,1"),
                format!("xor eax,eax\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n xor edx,edx"),
                format!("xor eax,eax\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov edx,2"),
                format!("xor eax,eax\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov rdx,0x100000001"),
            ]{let(_t,x)=compile(&probe(&asm,&format!("{body}\n syscall")));let o=pair(&x,&d,&[0;32],&[0;32]);assert_eq!(o.status.signal(),Some(31),"{body}: {o:?}");assert!(o.stdout.is_empty());}
        }
        for syscall in [2, 5, 8, 9, 10, 12, 32, 33, 59, 72, 135, 157, 257, 292, 436] {
            let (_t, x) = compile(&probe(
                &asm,
                &format!("mov eax,{syscall}\n xor edi,edi\n syscall"),
            ));
            let o = pair(&x, &d, &[0; 32], &[0; 32]);
            assert_eq!(o.status.signal(), Some(31), "{syscall}: {o:?}");
            assert!(o.stdout.is_empty());
        }
    }
    #[test]
    fn actual_fixed_loop_machine_code_and_count_clear_initialized_result() {
        let asm = code();
        let (d, x) = compile(&asm);
        let dis = Command::new("objdump")
            .args(["-d", "-Mintel"])
            .arg(&x)
            .output()
            .unwrap();
        assert!(dis.status.success());
        let text = String::from_utf8(dis.stdout).unwrap();
        let patterns = [
            "mov    dl,BYTE PTR [rsi+rcx*1]",
            "xor    dl,BYTE PTR [rdi+rcx*1]",
            "or     al,dl",
            "inc    ecx",
            "cmp    ecx,0x20",
            "jb ",
        ];
        let lines: Vec<_> = text.lines().collect();
        assert!(
            lines
                .windows(6)
                .any(|w| w.iter().zip(patterns).all(|(line, pat)| line.contains(pat))),
            "fixed native reduction sequence not found"
        );
        let instrumented = asm
            .replacen(
                ".Lsecret_equal_loop:\n",
                ".Lsecret_equal_loop:\n  inc QWORD PTR [rip+.Ltest_iterations]\n",
                1,
            )
            .replacen(
                ".Lsecret_stat: .zero 144",
                ".Lsecret_stat: .zero 144\n.Ltest_iterations: .zero 8",
                1,
            );
        let a = vec![0x87; 32];
        for i in [None, Some(0), Some(15), Some(31), Some(32)] {
            let mut b = a.clone();
            let (tag, val, count) = match i {
                None => (0, 1, 32),
                Some(32) => {
                    b.pop();
                    (1, 0, 0)
                }
                Some(n) => {
                    b[n] ^= 0xff;
                    (0, 0, 32)
                }
            };
            let body=format!("call .Lsecret_candidate\n call .Lsecret_expected\n sub rsp,16\n mov rdi,rsp\n call .Lsecret_compare\n cmp QWORD PTR [rsp],{tag}\n jne .Lsecret_integrity\n cmp QWORD PTR [rsp+8],{val}\n jne .Lsecret_integrity\n cmp QWORD PTR [rip+.Ltest_iterations],{count}\n jne .Lsecret_integrity\n cmp QWORD PTR [rip+.Lsecret_state],3\n jne .Lsecret_integrity\n cmp QWORD PTR [rip+.Lsecret_candidate_valid],0\n jne .Lsecret_integrity\n cmp QWORD PTR [rip+.Lsecret_expected_valid],0\n jne .Lsecret_integrity\n lea rsi,[rip+.Lsecret_candidate_buf]\n mov ecx,66\n .Ltest_clear:\n cmp BYTE PTR [rsi],0\n jne .Lsecret_integrity\n inc rsi\n loop .Ltest_clear\n xor edi,edi\n jmp .Lexit");
            let (_t, x) = compile(&probe(&instrumented, &body));
            let o = pair(&x, &d, &a, &b);
            assert_eq!(o.status.code(), Some(0), "{i:?}: {o:?}");
            assert!(o.stdout.is_empty());
        }
    }
    #[test]
    fn private_state_invalid_and_generic_forced_read_errors() {
        let asm = code();
        let d = Temp::new();
        for body in ["call .Lsecret_expected","call .Lsecret_candidate\n call .Lsecret_candidate","sub rsp,16\n mov rdi,rsp\n call .Lsecret_compare","call .Lsecret_candidate\n call .Lsecret_expected\n call .Lsecret_expected","call .Lsecret_candidate\n call .Lsecret_expected\n mov QWORD PTR [rip+.Lsecret_candidate_valid],2\n sub rsp,16\n mov rdi,rsp\n call .Lsecret_compare","call .Lsecret_candidate\n call .Lsecret_expected\n sub rsp,16\n mov rdi,rsp\n call .Lsecret_compare\n mov rdi,rsp\n call .Lsecret_compare"]{
            let(_t,x)=compile(&probe(&asm,body));let o=pair(&x,&d,&[0;32],&[0;32]);assert_eq!(o.status.code(),Some(103),"{body}: {o:?}");assert!(o.stdout.is_empty());
        }
        let mark = "  syscall\n  test rax,rax\n  js .Lsecret_read_invalid";
        assert_eq!(asm.matches(mark).count(), 1);
        // Force either descriptor's read failure, without asserting a real disk fault.
        for fd in [0, 3] {
            let forced=format!("  syscall\n  cmp edi,{fd}\n  jne .Ltest_read_status\n  mov rax,-4\n .Ltest_read_status:\n  test rax,rax\n  js .Lsecret_read_invalid");
            let (_t, x) = compile(&asm.replacen(mark, &forced, 1));
            success(pair(&x, &d, &[0; 32], &[0; 32]), "InvalidInput");
        }
    }
}
