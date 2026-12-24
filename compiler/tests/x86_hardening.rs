#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    net::TcpListener,
    os::unix::process::ExitStatusExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::Duration,
};
const GUARD:&str="  mov eax, 135\n  mov edi, -1\n  syscall\n  test rax, rax\n  js .Lstartup_fail\n  test eax, 0x0400000\n  jnz .Lstartup_fail\n";
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "xeo-hardening-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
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
fn db_emitters() -> Vec<(&'static str, String)> {
    use xeo_compiler as x;
    let fp = [0xae; 32];
    let app = x::db::parse_application(include_str!(
        "../../examples/postgresql_native/assertion.xeo"
    ))
    .unwrap();
    let handler = x::db::parse_application(include_str!(
        "../../examples/postgresql_native_handler/apply.xeo"
    ))
    .unwrap();
    let write = x::db::parse_write_application(include_str!(
        "../../examples/postgresql_native_transaction/atomic.xeo"
    ))
    .unwrap();
    let catch = x::db::parse_write_application(include_str!(
        "../../examples/postgresql_native_rollback/catch.xeo"
    ))
    .unwrap();
    let staged = x::db::parse_write_application(include_str!(
        "../../examples/postgresql_native_staged/inner_catch.xeo"
    ))
    .unwrap();
    let mixed = x::db::parse_mixed_application(include_str!(
        "../../examples/postgresql_native_mixed/derived_invoice.xeo"
    ))
    .unwrap();
    let ordered = x::db::parse_ordered_application(include_str!(
        "../../examples/postgresql_native_plan/ledger.xeo"
    ))
    .unwrap();
    let nullable = x::db::parse_input_nullable_record_read_ordered_application(include_str!(
        "../../examples/postgresql_native_input_nullable_record_read/billing.xeo"
    ))
    .unwrap();
    vec![
        ("read", x::db_child::generate(&app, &fp)),
        ("handler", x::db_child::generate(&handler, &fp)),
        ("write", x::db_write_child::generate(&write, &fp)),
        ("catch", x::db_rollback_child::generate(&catch, &fp)),
        ("staged", x::db_staged_child::generate(&staged, &fp)),
        ("mixed", x::db_mixed_child::generate(&mixed, &fp)),
        ("ordered", x::db_ordered_child::generate(&ordered, &fp)),
        ("nullable", x::db_ordered_child::generate(&nullable, &fp)),
    ]
}
fn ordinary_emitters() -> Vec<(&'static str, String)> {
    use xeo_compiler as x;
    let mut result = vec![];
    for (label, imports, body, cap) in [
        ("pure", "", "", ""),
        ("arena", "", "let a=allocate(UInt64(7))", ""),
        (
            "heap",
            "import std.heap",
            "let a=heap.box(UInt64(7))",
            "[memory.heap]\npages=1\n",
        ),
        (
            "gc",
            "import std.gc",
            "let a=gc.node(UInt64(7))",
            "[memory.gc]\npages=1\n",
        ),
        (
            "typed_gc",
            "import std.gc",
            "let a:Gc<UInt8>=gc.node(UInt8(7))",
            "[memory.gc]\npages=1\n",
        ),
    ] {
        let s = format!(
            "import std.io {imports} fn main(){{{body} io.println(\"ready\") while true{{}}}}"
        );
        let m = x::manifest::Manifest::parse(&format!(
            "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n{cap}"
        ))
        .unwrap();
        let (_, a) =
            x::assembly_with_manifest(&s, Some(&m)).unwrap_or_else(|e| panic!("{label}: {e:?}"));
        result.push((label, a));
    }
    result
}
fn listener(http: bool) -> String {
    use xeo_compiler as x;
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (module, op) = if http { ("web", "web") } else { ("net", "net") };
    let s = format!("import std.{module} fn main(){{{op}.serve({port},\"ready\")}}");
    let m = x::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"
    ))
    .unwrap();
    x::assembly_with_manifest(&s, Some(&m)).unwrap().1
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start(p: &PathBuf) -> Running {
    Running(
        Command::new(p)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}
fn check_maps(label: &str, c: &Child) {
    let proc = format!("/proc/{}", c.id());
    let maps = fs::read_to_string(format!("{proc}/maps")).unwrap();
    assert!(!maps.is_empty(), "{label} empty maps");
    assert!(
        maps.lines()
            .any(|l| l.contains("r-xp") && l.contains("/app")),
        "{label} no RX app: {maps}"
    );
    assert!(
        maps.lines()
            .any(|l| l.contains("[stack]") && l.contains("rw-p")),
        "{label} stack: {maps}"
    );
    for l in maps.lines() {
        let p = l.split_whitespace().nth(1).unwrap();
        assert!(!(p.contains('w') && p.contains('x')), "{label}: {l}");
    }
    let status = fs::read_to_string(format!("{proc}/status")).unwrap();
    assert!(
        status.lines().any(|l| l == "NoNewPrivs:\t1"),
        "{label}: {status}"
    );
    assert!(
        status.lines().any(|l| l == "Seccomp:\t2"),
        "{label}: {status}"
    );
}
fn all_emitters() -> Vec<(&'static str, String, &'static str)> {
    let mut a = vec![];
    a.extend(
        ordinary_emitters()
            .into_iter()
            .map(|(l, s)| (l, s, "  call .Lfn0\n")),
    );
    a.push(("raw_listener", listener(false), ".Laccept_next:\n"));
    a.push(("http_listener", listener(true), ".Laccept_next:\n"));
    a.extend(
        db_emitters()
            .into_iter()
            .map(|(l, s)| (l, s, ".Lsandboxed:\n")),
    );
    a
}
#[test]
fn actual_forced_personality_failure_precedes_effects_all_emitters() {
    for (label, asm, _) in all_emitters() {
        assert_eq!(asm.matches(GUARD).count(), 1, "{label}");
        let pos = asm.find(GUARD).unwrap();
        assert!(
            asm[..pos].contains("mov edi, 38") || asm[..pos].contains("mov edi,38"),
            "{label}"
        );
        assert!(
            asm[pos..].contains("mov edi, 22") || asm[pos..].contains("mov edi,22"),
            "{label}"
        );
        for word in ["  mov rax, -1\n", "  mov eax, 0x0400000\n"] {
            let guard = GUARD.replacen("  test rax, rax\n", &format!("{word}  test rax, rax\n"), 1);
            let (_d, p) = compile(&asm.replacen(GUARD, &guard, 1));
            let output = Command::new(p)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(125),
                "{label} {word}: {output:?}"
            );
            assert!(output.stdout.is_empty(), "{label}");
        }
    }
}
#[test]
fn actual_kernel_postfilter_mapping_and_other_syscalls_denied() {
    for (label, asm, marker) in all_emitters() {
        for syscall in [135, 9, 10, 11, 12, 2, 257, 59] {
            let probe = format!("  mov eax, {syscall}\n  xor edi, edi\n  syscall\n");
            assert!(asm.contains(marker), "{label} missing {marker}");
            let a = if marker.starts_with('.') {
                asm.replacen(marker, &format!("{marker}{probe}"), 1)
            } else {
                asm.replacen(marker, &format!("{probe}{marker}"), 1)
            };
            let (_d, p) = compile(&a);
            let o = Command::new(p)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .unwrap();
            assert_eq!(
                o.status.signal(),
                Some(31),
                "{label} syscall {syscall}: {o:?}"
            );
            assert!(o.stdout.is_empty());
        }
    }
}
#[test]
fn actual_runtime_maps_all_profiles_no_writable_executable_pages() {
    for (label, asm) in ordinary_emitters() {
        let (_d, p) = compile(&asm);
        let mut c = start(&p);
        let mut line = String::new();
        BufReader::new(c.0.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n", "{label}");
        check_maps(label, &c.0);
    }
    for (label, asm) in [("raw", listener(false)), ("http", listener(true))] {
        let (_d, p) = compile(&asm);
        let mut c = start(&p);
        // Listener reaches its exact seccomp poll and remains in the bounded accept wait.
        thread::sleep(Duration::from_millis(50));
        assert!(c.0.try_wait().unwrap().is_none(), "{label}");
        check_maps(label, &c.0);
    }
    for (label, asm) in db_emitters() {
        let (_d, p) = compile(&asm);
        let mut c = start(&p);
        let mut magic = [0; 8];
        c.0.stdout.as_mut().unwrap().read_exact(&mut magic).unwrap();
        assert_eq!(&magic[..4], b"XEOQ", "{label}");
        check_maps(label, &c.0);
    }
}
