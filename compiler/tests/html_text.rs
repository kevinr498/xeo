use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
const SOURCE: &str = include_str!("../../examples/html_text/main.xeo");
const POLICY: &str = include_str!("../../examples/html_text/xeo.toml");
fn manifest() -> Manifest {
    Manifest::parse(POLICY).unwrap()
}
#[test]
fn explicit_html_text_token_and_exact_single_sink_only() {
    let m = manifest();
    let (ir, asm) = assembly_with_manifest(SOURCE, Some(&m)).unwrap();
    assert!(ir.html_text && !ir.stdout && !ir.input_decimal && !ir.secret_equal);
    assert_eq!(ir.functions.len(), 3);
    assert!(asm.contains(".Lhtml_text_emit:") && !asm.contains(".Lio_write:"));
    assert!(check_with_manifest(SOURCE, None).is_err());
    for s in [
        SOURCE.replace("import std.html",""),
        SOURCE.replace("let raw:","var raw:"),
        SOURCE.replace("Untrusted<HtmlTextAscii>","Untrusted<DecimalLine>"),
        SOURCE.replace("Untrusted<HtmlTextAscii>","String"),
        SOURCE.replace("html.readText()","html.readText(1)"),
        SOURCE.replace("let raw:","let html:"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(\"<x>\")"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(raw,raw)"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(unwrap(raw))"),
        SOURCE.replace("html.writeEscapedText(raw)","io.println(raw)"),
        SOURCE.replace("html.writeEscapedText(raw)","let c=raw"),
        SOURCE.replace("html.writeEscapedText(raw)","let c=&raw"),
        SOURCE.replace("html.writeEscapedText(raw)","return"),
        SOURCE.replace("html.writeEscapedText(raw)","if true {html.writeEscapedText(raw)}"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(raw) html.writeEscapedText(raw)"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(raw) io.println(\"x\")"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(raw[0])"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeEscapedText(String(raw))"),
        SOURCE.replace("html.writeEscapedText(raw)","let text=html.writeEscapedText(raw)"),
        SOURCE.replace("html.writeEscapedText(raw)","html.writeAttribute(raw)"),
        format!("import std.io {SOURCE}"),format!("import std.input {SOURCE}"),format!("import std.secret {SOURCE}"),
        format!("import std.heap {SOURCE}"),format!("import std.gc {SOURCE}"),format!("import std.web {SOURCE}"),
        format!("type HtmlTextAscii=distinct UInt64 {SOURCE}"),
        format!("{SOURCE} fn other(){{}}"),
        "type HtmlTextAscii=distinct UInt64 fn main(){let x=HtmlTextAscii(1) html.writeEscapedText(x)}".into()
    ]{assert!(check_with_manifest(&s,Some(&m)).is_err(),"accepted: {s}");}
    let no_stdout = Manifest::parse(
        "[security]\ndefault=\"deny\"\n[html.text]\nformat=\"printable-ascii-escape-v1\"",
    )
    .unwrap();
    let stdout_only =
        Manifest::parse("[security]\ndefault=\"deny\"\n[console]\nstdout=true").unwrap();
    assert!(check_with_manifest(SOURCE, Some(&no_stdout)).is_err());
    assert!(check_with_manifest(SOURCE, Some(&stdout_only)).is_err());
    let (i, a) = assembly_with_manifest("fn main(){}", Some(&m)).unwrap();
    assert!(!i.html_text && !a.contains(".Lhtml_text_read:"));
    // Similar ordinary types have no authority over the sealed text sink.
    assert!(xeo_compiler::check(
        "type HtmlTextAscii=distinct UInt64 fn main(){let x=HtmlTextAscii(1)}"
    )
    .is_ok());
    for extra in [
        "[html.text]", "[html.text]\nformat=\"utf8\"",
        "[html.text]\nformat=\"printable-ascii-escape-v1\"\nformat=\"printable-ascii-escape-v1\"",
        "[html.text]\nformat=\"printable-ascii-escape-v1\"\nallow_raw=true",
        "[html.text]\nformat=\"printable-ascii-escape-v1\"\n[input.stdin]\nformat=\"uint64-decimal-line-v1\"",
        "[html.text]\nformat=\"printable-ascii-escape-v1\"\n[secret.compare]\nformat=\"fixed32-equality-v1\"",
        "[html.text]\nformat=\"printable-ascii-escape-v1\"\n[network.inbound]\ntcp=[1234]",
    ]{assert!(Manifest::parse(&format!("[security]\ndefault=\"deny\"\n{extra}")).is_err(),"{extra}");}
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::{Seek, SeekFrom},
        os::{
            fd::{FromRawFd, OwnedFd},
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
                "xeo-html-text-{}-{}",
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
    fn data(d: &Temp, b: &[u8]) -> File {
        let p = d.0.join("input");
        fs::write(&p, b).unwrap();
        File::open(p).unwrap()
    }
    fn run(x: &PathBuf, f: impl Into<Stdio>) -> Output {
        Command::new(x).stdin(f).output().unwrap()
    }
    fn escape(b: &[u8]) -> Vec<u8> {
        let mut v = vec![];
        for &c in b {
            match c {
                b'&' => v.extend(b"&amp;"),
                b'<' => v.extend(b"&lt;"),
                b'>' => v.extend(b"&gt;"),
                b'"' => v.extend(b"&quot;"),
                b'\'' => v.extend(b"&#39;"),
                _ => v.push(c),
            }
        }
        v
    }
    fn exact(o: Output, code: i32, bytes: &[u8]) {
        assert_eq!(o.status.code(), Some(code), "{o:?}");
        assert_eq!(o.stdout, bytes);
        assert!(o.stderr.is_empty());
    }
    #[test]
    fn actual_complete_validation_and_exact_ascii_escape_boundaries() {
        let (d, x) = compile(&code());
        for bytes in [
            b"".to_vec(),
            b"<script>alert(\"X\")</script> & 'hello'".to_vec(),
            b"&lt;&#39;&amp;&quot;".to_vec(),
            b"</textarea><img src=x onerror=alert(1)>".to_vec(),
            (32..127).collect(),
            vec![b'"'; 128],
            vec![b'&'; 128],
            vec![b'A'; 128],
            vec![b' '; 128],
        ] {
            exact(run(&x, data(&d, &bytes)), 0, &escape(&bytes));
        }
        for c in 32..127 {
            exact(run(&x, data(&d, &[c])), 0, &escape(&[c]));
        }
        for c in (0..32).chain(127..=255) {
            let mut b = vec![b'<'; 127];
            b.push(c);
            exact(run(&x, data(&d, &b)), 104, b"");
        }
        for l in [129, 130, 768, 1024] {
            exact(run(&x, data(&d, &vec![b'"'; l])), 104, b"");
        }
        // Valid empty at current EOF and exact offset, not absolute file beginning.
        let mut f = data(&d, b"skip<&");
        f.seek(SeekFrom::Start(4)).unwrap();
        exact(run(&x, f), 0, b"&lt;&amp;");
        let mut f = data(&d, b"x");
        f.seek(SeekFrom::End(0)).unwrap();
        exact(run(&x, f), 0, b"");
        let mut f = data(&d, &[b'X'; 1000]);
        exact(run(&x, f.try_clone().unwrap()), 104, b"");
        assert_eq!(f.stream_position().unwrap(), 129);
        let mut f = data(&d, &[b'"'; 128]);
        exact(run(&x, f.try_clone().unwrap()), 0, &escape(&[b'"'; 128]));
        assert_eq!(f.stream_position().unwrap(), 128);
    }
    #[test]
    fn actual_descriptor_denial_and_forced_sigpipe_startup_failure() {
        let (d, x) = compile(&code());
        let p = d.0.join("input");
        fs::write(&p, b"<x>").unwrap();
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
            File::from(OwnedFd::from(UnixStream::pair().unwrap().0)),
        ] {
            exact(run(&x, f), 125, b"");
        }
        exact(run(&x, Stdio::piped()), 125, b"");
        let fifo = d.0.join("fifo");
        assert!(Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        exact(
            run(
                &x,
                OpenOptions::new()
                    .read(true)
                    .custom_flags(0x800)
                    .open(&fifo)
                    .unwrap(),
            ),
            125,
            b"",
        );
        let o = Command::new("sh")
            .args(["-c", "exec 0<&-; exec \"$1\"", "sh"])
            .arg(&x)
            .output()
            .unwrap();
        exact(o, 125, b"");
        let asm = code();
        let mark="  mov eax, 13\n  mov edi, 13\n  lea rsi, [rip + .Lhtml_sigpipe_ignore]\n  xor edx, edx\n  mov r10d, 8\n  syscall\n";
        assert_eq!(asm.matches(mark).count(), 1);
        let (_t, x) = compile(&asm.replacen(mark, &format!("{mark}  mov rax,-1\n"), 1));
        let mut f = data(&d, b"<x>");
        exact(run(&x, f.try_clone().unwrap()), 125, b"");
        assert_eq!(f.stream_position().unwrap(), 0);
    }
    extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn close(fd: i32) -> i32;
    }
    #[test]
    fn actual_transport_failures_are_not_validation_or_signal_failure() {
        let (d, x) = compile(&code());
        for b in [b"<x>".as_slice(), b""] {
            let valid = !b.is_empty();
            let o = Command::new(&x)
                .stdin(data(&d, b))
                .stdout(File::options().write(true).open("/dev/full").unwrap())
                .output()
                .unwrap();
            exact(o, if valid { 74 } else { 0 }, b"");
        }
        let o = Command::new("sh")
            .args(["-c", "exec 1>&-; exec \"$1\"", "sh"])
            .arg(&x)
            .stdin(data(&d, b"<x>"))
            .output()
            .unwrap();
        exact(o, 74, b"");
        let o = Command::new("sh")
            .args(["-c", "exec 1>&-; exec \"$1\"", "sh"])
            .arg(&x)
            .stdin(data(&d, b"<x>\n"))
            .output()
            .unwrap();
        exact(o, 104, b"");
        // SAFETY: pipe creates two test-only owned descriptors; close read end
        // before spawning the executable, transfer write end exactly once.
        for (bytes, status) in [(b"<x>".as_slice(), 74), (b"<x>\n".as_slice(), 104)] {
            let mut fds = [-1; 2];
            assert_eq!(unsafe { pipe(fds.as_mut_ptr()) }, 0);
            assert_eq!(unsafe { close(fds[0]) }, 0);
            let out = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let o = Command::new(&x)
                .stdin(data(&d, bytes))
                .stdout(Stdio::from(out))
                .output()
                .unwrap();
            exact(o, status, b"");
        }
    }
    fn probe(asm: &str, body: &str) -> String {
        let mark = "  call .Lfn0\n";
        assert!(asm.contains(mark));
        asm.replacen(mark, &format!("{body}\n{mark}"), 1)
    }
    #[test]
    fn actual_kernel_exact_read_write_pointer_pair_and_other_syscall_denial() {
        let asm = code();
        let d = Temp::new();
        for (syscall, fd, ptr) in [
            (0, 0, ".Lhtml_write_byte"),
            (1, 1, ".Lhtml_read_byte"),
            (0, 1, ".Lhtml_read_byte"),
            (1, 0, ".Lhtml_write_byte"),
            (0, 3, ".Lhtml_read_byte"),
            (1, 2, ".Lhtml_write_byte"),
        ] {
            let body = format!(
                "mov eax,{syscall}\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov edx,1\n syscall"
            );
            let (_t, x) = compile(&probe(&asm, &body));
            let o = run(&x, data(&d, b"abc"));
            assert_eq!(o.status.signal(), Some(31), "{body}: {o:?}");
            assert!(o.stdout.is_empty());
        }
        for (syscall, fd, ptr) in [(0, 0, ".Lhtml_read_byte"), (1, 1, ".Lhtml_write_byte")] {
            for body in [
                format!("mov eax,{syscall}\n mov rdi,{}\n lea rsi,[rip+{ptr}]\n mov edx,1",0x100000000u64+fd),
                format!("mov eax,{syscall}\n mov edi,{fd}\n lea rsi,[rip+{ptr}+1]\n mov edx,1"),
                format!("mov eax,{syscall}\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov rbx,0x100000000\n add rsi,rbx\n mov edx,1"),
                format!("mov eax,{syscall}\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n xor edx,edx"),
                format!("mov eax,{syscall}\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov edx,2"),
                format!("mov eax,{syscall}\n mov edi,{fd}\n lea rsi,[rip+{ptr}]\n mov rdx,0x100000001"),
            ]{
                let(_t,x)=compile(&probe(&asm,&format!("{body}\n syscall")));let o=run(&x,data(&d,b"abc"));assert_eq!(o.status.signal(),Some(31),"{body}: {o:?}");assert!(o.stdout.is_empty());
            }
        }
        for syscall in [
            2, 5, 8, 9, 10, 12, 13, 14, 32, 33, 59, 72, 135, 157, 257, 292, 436,
        ] {
            let (_t, x) = compile(&probe(
                &asm,
                &format!("mov eax,{syscall}\n xor edi,edi\n syscall"),
            ));
            let o = run(&x, data(&d, b"abc"));
            assert_eq!(o.status.signal(), Some(31), "{syscall}: {o:?}");
            assert!(o.stdout.is_empty());
        }
    }
    #[test]
    fn clear_private_buffers_on_valid_invalid_and_partial_transport_failure() {
        let asm = code();
        let d = Temp::new();
        let marker = "  mov QWORD PTR [rip+.Lhtml_bad],0\n  test r8d,r8d";
        assert_eq!(asm.matches(marker).count(), 1);
        let checked=asm.replacen(marker,"  mov QWORD PTR [rip+.Lhtml_bad],0\n  lea rdi,[rip+.Lhtml_input]\n  mov ecx,898\n.Ltest_clear:\n  cmp BYTE PTR [rdi],0\n  jne .Ltest_clear_failure\n  inc rdi\n  loop .Ltest_clear\n  cmp QWORD PTR [rip+.Lhtml_length],0\n  jne .Ltest_clear_failure\n  cmp QWORD PTR [rip+.Lhtml_bad],0\n  jne .Ltest_clear_failure\n  jmp .Ltest_clear_ok\n.Ltest_clear_failure:\n  mov edi,106\n  jmp .Lexit\n.Ltest_clear_ok:\n  test r8d,r8d",1);
        let (_t, x) = compile(&checked);
        exact(run(&x, data(&d, b"<\"&>")), 0, b"&lt;&quot;&amp;&gt;");
        exact(run(&x, data(&d, b"<bad>\n")), 104, b"");
        let mark = "  syscall\n  cmp rax,1\n  jne .Lhtml_transport_fail";
        assert_eq!(checked.matches(mark).count(), 1);
        let partial=checked.replacen(mark,"  cmp r10,2\n  je .Ltest_force_write_failure\n  syscall\n  jmp .Ltest_write_status\n.Ltest_force_write_failure:\n  mov rax,-32\n.Ltest_write_status:\n  cmp rax,1\n  jne .Lhtml_transport_fail",1);
        let (_t, x) = compile(&partial);
        exact(run(&x, data(&d, b"\"<x>")), 74, b"&q");
        let mark = "  syscall\n  test rax,rax\n  je .Lhtml_read_done";
        assert_eq!(checked.matches(mark).count(), 1);
        let forced = checked.replacen(
            mark,
            "  syscall\n  mov rax,-4\n  test rax,rax\n  je .Lhtml_read_done",
            1,
        );
        let (_t, x) = compile(&forced);
        exact(run(&x, data(&d, b"<x>")), 104, b"");
        for body in [
            "call .Lhtml_text_emit",
            "call .Lhtml_text_read\n call .Lhtml_text_read",
            "call .Lhtml_text_read\n mov QWORD PTR [rip+.Lhtml_length],129\n call .Lhtml_text_emit",
            "call .Lhtml_text_read\n mov QWORD PTR [rip+.Lhtml_bad],2\n call .Lhtml_text_emit",
        ] {
            let (_t, x) = compile(&probe(&checked, body));
            exact(run(&x, data(&d, b"<x>")), 105, b"");
        }
        let (_t, x) = compile(&probe(
            &checked,
            "call .Lhtml_text_read\n call .Lhtml_text_emit\n call .Lhtml_text_emit",
        ));
        exact(run(&x, data(&d, b"<x>")), 105, b"&lt;x&gt;");
    }
}
