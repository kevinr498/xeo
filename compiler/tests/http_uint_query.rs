use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
const SOURCE: &str = include_str!("../../examples/http_uint_query/serve.xeo");
const POLICY: &str = include_str!("../../examples/http_uint_query/xeo.toml");
fn manifest() -> Manifest {
    Manifest::parse(POLICY).unwrap()
}
fn source(port: u16, body: &str) -> String {
    format!("import std.web fn handle(value:UInt64)->UInt64{{{body}}} fn main(){{web.serveUIntQuery({port},\"value\",handle)}}")
}
#[test]
fn exact_handler_authority_identity_signature_and_closed_ir() {
    let m = manifest();
    let (ir, asm) = assembly_with_manifest(SOURCE, Some(&m)).unwrap();
    let l = ir.listener.unwrap();
    assert!(l.uint_query() && l.http && !l.text_query && !ir.stdout);
    assert_eq!(l.uint_handler_name(), Some("handle"));
    assert!(
        asm.contains("call .Lfn0") && asm.contains(".Lfn0:") && asm.contains(".Larithmetic_fail:")
    );
    assert!(check_with_manifest(SOURCE, None).is_err());
    let ordinary =
        Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18087]").unwrap();
    assert!(check_with_manifest(SOURCE, Some(&ordinary)).is_err());
    assert!(check_with_manifest(
        "import std.web fn main(){web.serve(18087,\"hello\")}",
        Some(&m)
    )
    .is_err());
    assert!(check_with_manifest("fn main(){}", Some(&m))
        .unwrap()
        .listener
        .is_none());
    for s in [
        SOURCE.replace("import std.web", "import std.net"),
        SOURCE.replace("18087", "18088"),
        SOURCE.replace("\"value\"", "\"other\""),
        SOURCE.replace(", handle", ", missing"),
        SOURCE.replace(", handle", ", handle(UInt64(1))"),
        SOURCE.replace(", handle", ""),
        SOURCE.replace("web.serveUIntQuery", "web.serveTextQuery"),
        SOURCE.replace("value: UInt64", "value: UInt32"),
        SOURCE.replace("value: UInt64", "value: &UInt64"),
        SOURCE.replace("value: UInt64", "value: UInt64, other: UInt64"),
        SOURCE.replace("-> UInt64", "-> UInt32"),
        SOURCE.replace("fn handle(", "fn handle<T>("),
        SOURCE.replace("return value * UInt64(2)", "return handle(value)"),
        SOURCE.replace("return value * UInt64(2)", "main() return value"),
        SOURCE.replace("return value * UInt64(2)", "while true {} return value"),
        SOURCE.replace(
            "return value * UInt64(2)",
            "let a=allocate(value) return extract(a)",
        ),
        SOURCE.replace("return value * UInt64(2)", "let r=&value return value"),
        SOURCE.replace(
            "return value * UInt64(2)",
            "let a:[UInt64;1]=[value] return a[0]",
        ),
        SOURCE.replace("return value * UInt64(2)", "io.println(value) return value"),
        SOURCE.replace("return value * UInt64(2)", "return \"bad\""),
        SOURCE.replace("return value * UInt64(2)", "return true"),
        SOURCE.replace(
            "return value * UInt64(2)",
            "if false {return handle(value)} return value",
        ),
        SOURCE.replace("-> UInt64 {", "-> UInt64 ensures result==value {"),
        SOURCE.replace("fn main() {", "fn main() { let a=1"),
        format!("{SOURCE} fn other(){{}}"),
        format!("import std.io {SOURCE}"),
        format!("import std.input {SOURCE}"),
        format!("import std.secret {SOURCE}"),
        format!("import std.heap {SOURCE}"),
        format!("import std.gc {SOURCE}"),
    ] {
        assert!(check_with_manifest(&s, Some(&m)).is_err(), "accepted {s}");
    }
    for more in [
        "[web.uint_query]\nformat=\"uint64-decimal-json-v1\"",
        "[network.inbound]\ntcp=[18087]\n[web.uint_query]",
        "[network.inbound]\ntcp=[18087]\n[web.uint_query]\nformat=\"uint32\"",
        "[network.inbound]\ntcp=[18087]\n[web.uint_query]\nformat=\"uint64-decimal-json-v1\"\nformat=\"uint64-decimal-json-v1\"",
        "[network.inbound]\ntcp=[18087]\n[web.uint_query]\nformat=\"uint64-decimal-json-v1\"\n[console]\nstdout=true",
        "[network.inbound]\ntcp=[18087]\n[web.uint_query]\nformat=\"uint64-decimal-json-v1\"\n[web.text_query]\nformat=\"percent-ascii-html-text-v1\"",
    ]{assert!(Manifest::parse(&format!("[security]\ndefault=\"deny\"\n{more}")).is_err());}
    let big_frame = (0..256)
        .map(|n| format!("let local{n}=UInt64(1) "))
        .collect::<String>()
        + "return value";
    assert!(check_with_manifest(&source(18087, &big_frame), Some(&m)).is_err());
    let big_ir = "var x=value ".to_owned() + &"x=x+UInt64(1) ".repeat(160) + "return x";
    assert!(check_with_manifest(&source(18087, &big_ir), Some(&m)).is_err());
    let small_ir = "var x=value ".to_owned() + &"x=x+UInt64(1) ".repeat(80) + "return x";
    assert!(check_with_manifest(&source(18087, &small_ir), Some(&m)).is_ok());
}

const GRAPH_SOURCE: &str = include_str!("../../examples/http_uint_query_graph/serve.xeo");
const GRAPH_POLICY: &str = include_str!("../../examples/http_uint_query_graph/xeo.toml");
fn graph_source(port: u16, handler: &str, helpers: &str) -> String {
    format!("import std.web fn handle(value:UInt64)->UInt64{{{handler}}} {helpers} fn main(){{web.serveUIntQueryGraph({port},\"value\",handle)}}")
}
#[test]
fn exact_graph_manifest_identity_and_transitive_bounds() {
    let m = Manifest::parse(GRAPH_POLICY).unwrap();
    let (ir, asm) = assembly_with_manifest(GRAPH_SOURCE, Some(&m)).unwrap();
    let graph = ir.listener.unwrap().uint_graph_policy().unwrap();
    assert_eq!(graph,"web.uint_query.graph.functions=3\nweb.uint_query.graph.structural_nodes=14\nweb.uint_query.graph.expanded_nodes=26\nweb.uint_query.graph.activation_depth=3\nweb.uint_query.graph.stack_qwords=29\nweb.uint_query.graph.function.0=handle(UInt64)->UInt64\nweb.uint_query.graph.calls.0=2,1,1\nweb.uint_query.graph.function.1=double(UInt64)->UInt64\nweb.uint_query.graph.calls.1=2\nweb.uint_query.graph.function.2=add(UInt64,UInt64)->UInt64\nweb.uint_query.graph.calls.2=\n");
    for i in 0..3 {
        assert!(asm.contains(&format!(".Lfn{i}:")) && asm.contains(&format!("call .Lfn{i}")));
    }
    assert!(check_with_manifest(GRAPH_SOURCE, Some(&manifest())).is_err());
    assert!(check_with_manifest(GRAPH_SOURCE, None).is_err());
    assert!(check_with_manifest(
        &GRAPH_SOURCE.replace("serveUIntQueryGraph", "serveUIntQuery"),
        Some(&m)
    )
    .is_err());
    assert!(check_with_manifest(&SOURCE.replace("18087", "18088"), Some(&m)).is_err());
    assert!(check_with_manifest("fn main(){}", Some(&m))
        .unwrap()
        .listener
        .is_none());
    let id = "fn help(x:UInt64)->UInt64{return x}";
    let ok = |body: &str, helpers: &str| {
        check_with_manifest(&graph_source(18088, body, helpers), Some(&m)).is_ok()
    };
    assert!(ok("return help(value)", id));
    let cases=[
        ("return value",id),
        ("return handle(value)",id),
        ("return help(value)","fn help(x:UInt64)->UInt64{return handle(x)}"),
        ("if false {return handle(value)} return help(value)",id),
        ("return help(value)","fn help(x:UInt64)->UInt64{if false{return help(x)} return x}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{while false{} return x}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{if false{io.println(x)} return x}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{let a=[x,x] return a[0]}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{let a=&x return x}"),
        ("return help(value)","fn help<T>(x:T)->T{return x}"),
        ("return help(value)","fn help(x:UInt64)->UInt64 ensures result==x{return x}"),
        ("return help(value)","fn help(x:UInt32)->UInt64{return UInt64(x)}"),
        ("return help(value)","fn help(x:UInt64,y:UInt64)->UInt64{return x+y}"),
        ("return help(value)","fn help(x:UInt64)->Bool{return x==UInt64(0)}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{return x} fn unused(x:UInt64)->UInt64{return x}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{return main()}"),
        ("return help(value)","fn help(x:UInt64)->UInt64{return x} fn main(){}"),
        ("return f1(value)","fn f1(x:UInt64)->UInt64{return f2(x)} fn f2(x:UInt64)->UInt64{return f3(x)} fn f3(x:UInt64)->UInt64{return f4(x)} fn f4(x:UInt64)->UInt64{return x}"),
    ];
    for (h, fs) in cases {
        assert!(!ok(h, fs), "accepted {h} / {fs}");
    }
    assert!(ok("return f1(value)","fn f1(x:UInt64)->UInt64{return f2(x)} fn f2(x:UInt64)->UInt64{return f3(x)} fn f3(x:UInt64)->UInt64{return x}"));
    let big_frame = format!(
        "fn help(x:UInt64)->UInt64{{{}return x}}",
        (0..256).map(|i| format!("let a{i}=x ")).collect::<String>()
    );
    assert!(!ok("return help(value)", &big_frame));
    let big_nodes = format!(
        "fn help(x:UInt64)->UInt64{{var y=x {}return y}}",
        "y=y+UInt64(1) ".repeat(260)
    );
    assert!(!ok("return help(value)", &big_nodes));
    // Structural under1024, four activations and tiny frames, but repeated call
    // occurrences expand to >4096 syntactic work.
    let repeated = |name: &str, next: &str| {
        format!(
            "fn {name}(x:UInt64)->UInt64{{var y=x {}return y}}",
            format!("y={next}(y) ").repeat(12)
        )
    };
    let expensive = format!(
        "{} {} fn f3(x:UInt64)->UInt64{{return x}}",
        repeated("f1", "f2"),
        repeated("f2", "f3")
    );
    let handler = format!("var y=value {}return y", "y=f1(y) ".repeat(12));
    assert!(!ok(&handler, &expensive));
    // Maximum seven helper declarations, all reachable.
    let seven = (1..=7)
        .map(|i| format!("fn f{i}(x:UInt64)->UInt64{{return x}}"))
        .collect::<Vec<_>>()
        .join(" ");
    let handler = format!(
        "var y=value {}return y",
        (1..=7).map(|i| format!("y=f{i}(y) ")).collect::<String>()
    );
    assert!(ok(&handler, &seven));
    assert!(!ok(
        &handler,
        &format!("{seven} fn f8(x:UInt64)->UInt64{{return x}}")
    ));
}

const POST_SOURCE: &str = include_str!("../../examples/http_uint_json_post/serve.xeo");
const POST_POLICY: &str = include_str!("../../examples/http_uint_json_post/xeo.toml");
fn post_source(port: u16, body: &str) -> String {
    format!("import std.web fn handle(value:UInt64)->UInt64{{{body}}} fn main(){{web.serveUIntJson({port},\"value\",handle)}}")
}
#[test]
fn exact_post_authority_leaf_and_schema() {
    let m = Manifest::parse(POST_POLICY).unwrap();
    let (ir, asm) = assembly_with_manifest(POST_SOURCE, Some(&m)).unwrap();
    let l = ir.listener.unwrap();
    assert!(l.uint_json && l.uint_query() && l.http && l.uint_graph_policy().is_none());
    assert!(asm.contains(".Lpost_expected:") && asm.contains("call .Lfn0"));
    for old in [POLICY, GRAPH_POLICY] {
        let old =
            Manifest::parse(&old.replace("18087", "18089").replace("18088", "18089")).unwrap();
        assert!(check_with_manifest(POST_SOURCE, Some(&old)).is_err());
    }
    for source in [
        POST_SOURCE.replace("serveUIntJson", "serveUIntQuery"),
        POST_SOURCE.replace("serveUIntJson", "serveUIntQueryGraph"),
        POST_SOURCE.replace("18089", "18090"),
        POST_SOURCE.replace("\"value\"", "\"amount\""),
        POST_SOURCE.replace(", handle", ", handle(UInt64(1))"),
        POST_SOURCE.replace("value: UInt64", "value: UInt8"),
        POST_SOURCE.replace("return value * UInt64(2)", "return handle(value)"),
        POST_SOURCE.replace("return value * UInt64(2)", "io.println(value) return value"),
        POST_SOURCE.replace("return value * UInt64(2)", "while true{} return value"),
        POST_SOURCE.replace("fn main()", "fn help(x:UInt64)->UInt64{return x} fn main()"),
        format!("import std.io {POST_SOURCE}"),
        format!("import std.heap {POST_SOURCE}"),
        format!("import std.input {POST_SOURCE}"),
    ] {
        assert!(check_with_manifest(&source, Some(&m)).is_err(), "{source}");
    }
    assert!(check_with_manifest(POST_SOURCE, None).is_err());
    assert!(check_with_manifest("fn main(){}", Some(&m))
        .unwrap()
        .listener
        .is_none());
    for p in [
        POST_POLICY.replace("uint64-json-object-post-v1", "uint64-json-object-post-v2"),
        format!("{POST_POLICY}\nformat=\"uint64-json-object-post-v1\""),
        format!("{POST_POLICY}\n[console]\nstdout=true"),
        format!("{POST_POLICY}\n[web.text_query]\nformat=\"percent-ascii-html-text-v1\""),
    ] {
        assert!(Manifest::parse(&p).is_err(), "{p}");
    }
}

const PAIR_SOURCE: &str = include_str!("../../examples/http_uint_json_pair/serve.xeo");
const PAIR_POLICY: &str = include_str!("../../examples/http_uint_json_pair/xeo.toml");
fn pair_source(port: u16, body: &str) -> String {
    format!("import std.web fn handle(left:UInt64,right:UInt64)->UInt64{{{body}}} fn main(){{web.serveUIntJsonPair({port},\"left\",\"right\",handle)}}")
}
#[test]
fn exact_json_pair_authority_and_named_two_register_leaf() {
    let m = Manifest::parse(PAIR_POLICY).unwrap();
    let (ir, asm) = assembly_with_manifest(PAIR_SOURCE, Some(&m)).unwrap();
    let l = ir.listener.unwrap();
    assert!(l.uint_query() && l.uint_json && l.uint_json_pair && l.uint_graph_policy().is_none());
    assert!(asm.contains("mov rdi,QWORD PTR [rip+.Lpost_left]\n  mov rsi,rax\n  call .Lfn0"));
    assert!(asm.contains(".Lpost_pair_separator:"));
    for (src, pol) in [
        (SOURCE, POLICY),
        (GRAPH_SOURCE, GRAPH_POLICY),
        (POST_SOURCE, POST_POLICY),
    ] {
        let p = Manifest::parse(
            &pol.replace("18087", "18090")
                .replace("18088", "18090")
                .replace("18089", "18090"),
        )
        .unwrap();
        assert!(check_with_manifest(PAIR_SOURCE, Some(&p)).is_err());
        assert!(check_with_manifest(
            &src.replace("18087", "18090")
                .replace("18088", "18090")
                .replace("18089", "18090"),
            Some(&m)
        )
        .is_err());
    }
    assert!(check_with_manifest(PAIR_SOURCE, None).is_err());
    for s in [
        PAIR_SOURCE.replace("18090", "18091"),
        PAIR_SOURCE.replace("\"left\", \"right\"", "\"right\", \"left\""),
        PAIR_SOURCE.replace("\"left\", \"right\"", "\"left\", \"left\""),
        PAIR_SOURCE.replace("\"left\", \"right\"", "\"left\""),
        PAIR_SOURCE.replace("\"right\"", "\"value\""),
        PAIR_SOURCE.replace("left: UInt64, right: UInt64", "right: UInt64, left: UInt64"),
        PAIR_SOURCE.replace("left: UInt64", "left: UInt8"),
        PAIR_SOURCE.replace("right: UInt64", "right: &UInt64"),
        PAIR_SOURCE
            .replace("right: UInt64", "other: UInt64")
            .replace("left - right", "left - other"),
        PAIR_SOURCE
            .replace(", right: UInt64", "")
            .replace("left - right", "left"),
        PAIR_SOURCE.replace("-> UInt64", "-> UInt32"),
        PAIR_SOURCE.replace(", handle", ", handle(UInt64(1),UInt64(2))"),
        PAIR_SOURCE.replace("return left - right", "return handle(left,right)"),
        PAIR_SOURCE.replace("return left - right", "while true{} return left"),
        PAIR_SOURCE.replace("return left - right", "io.println(right) return left"),
        PAIR_SOURCE.replace(
            "fn main()",
            "fn helper(x:UInt64)->UInt64{return x} fn main()",
        ),
        format!("import std.io {PAIR_SOURCE}"),
        format!("import std.heap {PAIR_SOURCE}"),
        format!("import std.secret {PAIR_SOURCE}"),
    ] {
        assert!(check_with_manifest(&s, Some(&m)).is_err(), "accepted {s}");
    }
    for p in [
        PAIR_POLICY.replace("uint64-json-pair-post-v1", "uint64-json-pair-post-v2"),
        format!("{PAIR_POLICY}\nformat=\"uint64-json-pair-post-v1\""),
        format!("{PAIR_POLICY}\n[console]\nstdout=true"),
        format!("{PAIR_POLICY}\n[web.text_query]\nformat=\"percent-ascii-html-text-v1\""),
    ] {
        assert!(Manifest::parse(&p).is_err());
    }
    assert!(check_with_manifest("fn main(){}", Some(&m))
        .unwrap()
        .listener
        .is_none());
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::process::ExitStatusExt,
        },
        path::PathBuf,
        process::{Child, Command, Stdio},
        sync::atomic::{AtomicUsize, Ordering},
        thread,
        time::Duration,
    };
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "xeo-http-uint-{}-{}",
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
    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // Test-only reservation uses a unique non-ephemeral port with the same
    // non-SO_REUSEADDR constraints as the generated listener.
    extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const u8, len: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
    }
    fn reserve() -> TcpListener {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let ranges = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").unwrap();
        let r: Vec<u16> = ranges
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        for _ in 0..64000 {
            let port = (1024
                + (std::process::id() as usize * 997 + NEXT.fetch_add(1, Ordering::Relaxed))
                    % 64512) as u16;
            if (r[0]..=r[1]).contains(&port) {
                continue;
            }
            let fd = unsafe { socket(2, 1 | 0x80000, 0) };
            assert!(fd >= 0);
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let mut addr = [0u8; 16];
            addr[..2].copy_from_slice(&2u16.to_ne_bytes());
            addr[2..4].copy_from_slice(&port.to_be_bytes());
            addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
            if unsafe { bind(fd.as_raw_fd(), addr.as_ptr(), 16) } == 0
                && unsafe { listen(fd.as_raw_fd(), 1) } == 0
            {
                return TcpListener::from(fd);
            }
        }
        panic!("no non-ephemeral test port")
    }
    fn code(port: u16, body: &str) -> String {
        let m = Manifest::parse(&POLICY.replace("18087", &port.to_string())).unwrap();
        assembly_with_manifest(&source(port, body), Some(&m))
            .unwrap()
            .1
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
    fn start(x: &PathBuf) -> Running {
        Running(
            Command::new(x)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }
    fn connect(c: &mut Running, port: u16) -> TcpStream {
        for _ in 0..100 {
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                return s;
            }
            assert!(
                c.0.try_wait().unwrap().is_none(),
                "listener exited before connect"
            );
            thread::sleep(Duration::from_millis(5));
        }
        panic!("listener not ready")
    }
    fn request(
        body: &str,
        chunks: &[&[u8]],
        modify: impl FnOnce(String) -> String,
    ) -> (i32, Vec<u8>) {
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&modify(code(port, body)));
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        for (i, b) in chunks.iter().enumerate() {
            s.write_all(b).unwrap();
            if i + 1 < chunks.len() {
                thread::sleep(Duration::from_millis(5));
            }
        }
        let mut out = vec![];
        let mut buf = [0u8; 2048];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(e) => panic!("{e}"),
            }
        }
        (c.0.wait().unwrap().code().unwrap(), out)
    }
    fn line(value: &[u8]) -> Vec<u8> {
        [
            b"GET /number?value=".as_slice(),
            value,
            b" HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ]
        .concat()
    }
    fn json(n: u64) -> Vec<u8> {
        let body = n.to_string();
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{body}",body.len()).into_bytes()
    }
    #[test]
    fn actual_native_handler_execution_and_canonical_json_length() {
        for (body, n, want) in [
            ("return value", 0, 0),
            ("return value", u64::MAX, u64::MAX),
            ("return value*UInt64(2)", 42, 84),
            ("return value*UInt64(2)", 9, 18),
            ("return value+UInt64(1)", u64::MAX - 1, u64::MAX),
            ("return value/UInt64(3)", u64::MAX, u64::MAX / 3),
            ("return value%UInt64(5)", 19, 4),
            (
                "if value>UInt64(99){return value-UInt64(99)}else{return value+UInt64(3)}",
                123,
                24,
            ),
            (
                "if value>UInt64(99){return value-UInt64(99)}else{return value+UInt64(3)}",
                10,
                13,
            ),
            ("let x:UInt8=UInt8(value) return UInt64(x)", 255, 255),
            ("var x=value x+=UInt64(5) x*=UInt64(2) return x", 7, 24),
            (
                "if value==UInt64(2)||value==UInt64(3){return UInt64(1)}else{return UInt64(100)}",
                2,
                1,
            ),
        ] {
            let req = line(n.to_string().as_bytes());
            assert_eq!(request(body, &[&req], |a| a), (0, json(want)));
        }
        let a = b"GET /number?val";
        let b = b"ue=42 HTTP/1.1\r\nHo";
        let c = b"st: localhost\r\nConnection: close\r\n\r\n";
        assert_eq!(
            request("return value*UInt64(2)", &[a, b, c], |a| a),
            (0, json(84))
        );
    }
    #[test]
    fn actual_checked_native_traps_before_any_response_and_validation_precedes_handler() {
        for (body, n) in [
            ("return value+UInt64(1)", u64::MAX),
            ("return value*UInt64(2)", u64::MAX / 2 + 1),
            ("return value-UInt64(1)", 0),
            ("return value/UInt64(0)", 1),
            ("return value%UInt64(0)", 1),
            ("return UInt64(UInt8(value))", 256),
            ("return UInt64(Int64(value))", u64::MAX),
            ("let v=Int64(-9223372036854775808) return UInt64(-v)", 0),
        ] {
            assert_eq!(
                request(body, &[&line(n.to_string().as_bytes())], |a| a),
                (70, vec![]),
                "{body}"
            );
        }
        let trap = "return value/UInt64(0)";
        // Any malformed input reaching handler would trap70; actually every
        // invalid observed request fails76 without any response or handler call.
        for v in [
            b"".as_slice(),
            b"00",
            b"01",
            b"+1",
            b"-1",
            b"%30",
            b"1+2",
            b"1&value=2",
            b"1.0",
            b"1e1",
            b"1x",
            b"\xff",
            b"18446744073709551616",
            b"99999999999999999999",
            b"123456789012345678901",
        ] {
            assert_eq!(request(trap, &[&line(v)], |a| a), (76, vec![]), "{v:?}");
        }
        for req in [
            b"GET /number?value=42 HTTP/1.0\r\nHost: localhost\r\n\r\n".as_slice(),
            b"GET /number?value=42 HTTP/1.1\r\n\r\n",
            b"GET /number?value=42 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET /number?value=42 HTTP/1.1\r\nHost: localhost\r\nHost: localhost\r\n\r\n",
            b"GET /number?value=42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\nx",
            b"GET /number?value=42 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /number?value=42 HTTP/1.1\r\nHost: localhost\r\n\r\nx",
            b"GET /text?value=42 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ]{assert_eq!(request(trap,&[req],|a|a),(76,vec![]));}
        assert_eq!(request(trap, &[&line(b"42")], |a| a), (70, vec![]));
    }
    fn clear_probe(asm: String) -> String {
        let mark="  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n  xor eax, eax\n  rep stosb\n  mov edi, r8d\n";
        assert_eq!(asm.matches(mark).count(), 1);
        asm.replacen(mark,"  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n  xor eax,eax\n  rep stosb\n  lea rsi,[rip+.Lrequest]\n  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n.Ltest_uint_clear:\n  cmp BYTE PTR [rsi],0\n  jne .Ltest_uint_clear_failed\n  inc rsi\n  loop .Ltest_uint_clear\n  jmp .Ltest_uint_clear_ok\n.Ltest_uint_clear_failed:\n  mov r8d,106\n.Ltest_uint_clear_ok:\n  mov edi,r8d\n",1)
    }
    #[test]
    fn actual_private_clear_success_invalid_arithmetic_and_partial_send() {
        assert_eq!(
            request("return value", &[&line(b"145")], clear_probe),
            (0, json(145))
        );
        assert_eq!(
            request("return value", &[&line(b"015")], clear_probe),
            (76, vec![])
        );
        assert_eq!(
            request("return value/UInt64(0)", &[&line(b"145")], clear_probe),
            (70, vec![])
        );
        let mark = "  mov r10d, 0x4000\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n  cmp rax, -11";
        for fail in [false, true] {
            let expected = json(84);
            let (rc, out) = request("return value*UInt64(2)", &[&line(b"42")], |asm| {
                let asm = clear_probe(asm);
                assert_eq!(asm.matches(mark).count(), 1);
                let remainder = if fail {
                    "  mov rax,-32\n  jmp .Ltest_status\n"
                } else {
                    "  syscall\n  jmp .Ltest_status\n"
                };
                asm.replacen(mark,&format!("  mov r10d,0x4000\n  xor r8d,r8d\n  xor r9d,r9d\n  cmp QWORD PTR [rip+.Ltest_send_once],0\n  jne .Ltest_remainder\n  mov QWORD PTR [rip+.Ltest_send_once],1\n  mov edx,7\n  syscall\n  jmp .Ltest_status\n.Ltest_remainder:\n{remainder}.Ltest_status:\n  cmp rax,-11"),1).replacen(".Luint_response_end:",".Luint_response_end:\n.Ltest_send_once: .zero 8",1)
            });
            assert_eq!(rc, if fail { 74 } else { 0 });
            assert_eq!(
                out,
                if fail {
                    expected[..7].to_vec()
                } else {
                    expected
                }
            );
        }
    }
    #[test]
    fn actual_kernel_denies_non_profile_syscalls_and_bad_socket_args() {
        let asm = code(12345, "return value");
        let addr = asm
            .lines()
            .find(|s| s.starts_with("  .byte ") && s.ends_with(", 127, 0, 0, 1"))
            .unwrap();
        let asm = asm.replacen(addr, "  .byte 0, 0, 127, 0, 0, 1", 1);
        for body in [
            "mov eax,45\n mov edi,3\n lea rsi,[rip+.Lrecv_chunk]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrecv_chunk+1]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrecv_chunk]\n mov rdx,0x100000200\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Luint_response]\n mov edx,1\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov rdi,0x100000004\n lea rsi,[rip+.Lsend_chunk]\n mov edx,1\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,2049\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,0\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,1\n mov edx,501",
            "mov eax,288\n mov edi,3\n xor esi,esi\n xor edx,edx\n mov r10d,0",
            "mov eax,0\n xor edi,edi","mov eax,1\n mov edi,1","mov eax,2\n xor edi,edi","mov eax,9\n xor edi,edi","mov eax,59\n xor edi,edi","mov eax,135\n xor edi,edi",
        ]{
            let mark=".Laccept_next:\n";assert_eq!(asm.matches(mark).count(),1);
            let(_d,x)=compile(&asm.replacen(mark,&format!("{mark}{body}\n syscall\n"),1));let out=Command::new(x).stdin(Stdio::null()).output().unwrap();assert_eq!(out.status.signal(),Some(31),"{body}: {out:?}");assert!(out.stdout.is_empty());
        }
    }
    #[test]
    fn actual_bind_conflict_timeout_and_nx_maps() {
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&code(port, "return value"));
        let o = Command::new(&x).stdin(Stdio::null()).output().unwrap();
        assert_eq!(o.status.code(), Some(125));
        assert!(o.stdout.is_empty());
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&code(port, "return value"));
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        let maps = fs::read_to_string(format!("/proc/{}/maps", c.0.id())).unwrap();
        let status = fs::read_to_string(format!("/proc/{}/status", c.0.id())).unwrap();
        assert!(status.contains("NoNewPrivs:\t1") && status.contains("Seccomp:\t2"));
        assert!(maps
            .lines()
            .any(|l| l.contains("[stack]") && l.contains("rw-p")));
        assert!(maps.lines().all(|l| {
            let p = l.split_whitespace().nth(1).unwrap();
            !(p.contains('w') && p.contains('x'))
        }));
        let mut out = vec![];
        s.read_to_end(&mut out).unwrap();
        assert!(out.is_empty());
        assert_eq!(c.0.wait().unwrap().code(), Some(75));
    }

    fn graph_request(handler: &str, helpers: &str, value: &[u8]) -> (i32, Vec<u8>) {
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let m = Manifest::parse(&GRAPH_POLICY.replace("18088", &port.to_string())).unwrap();
        let (_, asm) =
            assembly_with_manifest(&graph_source(port, handler, helpers), Some(&m)).unwrap();
        let (_d, x) = compile(&asm);
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        s.write_all(&line(value)).unwrap();
        let mut out = vec![];
        match s.read_to_end(&mut out) {
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            Err(e) => panic!("{e}"),
        }
        (c.0.wait().unwrap().code().unwrap(), out)
    }
    #[test]
    fn native_graph_diamond_multiargument_conversion_and_traps() {
        let helpers="fn double(x:UInt64)->UInt64{return add(x,x)} fn add(a:UInt64,b:UInt64)->UInt64{return a+b}";
        for (n, want) in [(0, 0), (42, 168), (u64::MAX / 4, (u64::MAX / 4) * 4)] {
            assert_eq!(
                graph_request(
                    "return add(double(value),double(value))",
                    helpers,
                    n.to_string().as_bytes()
                ),
                (0, json(want))
            );
        }
        assert_eq!(
            graph_request(
                "return add(double(value),double(value))",
                helpers,
                (u64::MAX / 4 + 1).to_string().as_bytes()
            ),
            (70, vec![])
        );
        let six="fn six(a:UInt64,b:UInt8,c:Int16,d:Bool,e:UInt32,f:UInt64)->UInt64{if d{return a+UInt64(b)+UInt64(c)+UInt64(e)+f}else{return f}}";
        assert_eq!(
            graph_request(
                "return six(value,UInt8(2),Int16(3),true,UInt32(4),UInt64(5))",
                six,
                b"10"
            ),
            (0, json(24))
        );
        assert_eq!(
            graph_request(
                "return six(value,UInt8(2),Int16(3),false,UInt32(4),UInt64(5))",
                six,
                b"10"
            ),
            (0, json(5))
        );
        let branches="fn pick(x:UInt64)->UInt64{if positive(x){return UInt64(UInt8(x))}else{return UInt64(0)}} fn positive(x:UInt64)->Bool{return x>UInt64(0)}";
        for n in [0, 1, 255] {
            assert_eq!(
                graph_request("return pick(value)", branches, n.to_string().as_bytes()),
                (0, json(n))
            );
        }
        assert_eq!(
            graph_request("return pick(value)", branches, b"256"),
            (70, vec![])
        );
        let trap = "fn help(x:UInt64)->UInt64{return x/UInt64(0)}";
        assert_eq!(
            graph_request("return help(value)", trap, b"1"),
            (70, vec![])
        );
        for raw in [
            b"".as_slice(),
            b"01",
            b"%31",
            b"1&value=2",
            b"18446744073709551616",
        ] {
            assert_eq!(graph_request("return help(value)", trap, raw), (76, vec![]));
        }
        // The second argument is an otherwise fatal subcall. Ordinary short
        // circuit avoids it, while false takes the checked native trap.
        let short="fn check(x:UInt64)->Bool{return x/UInt64(0)==UInt64(0)} fn pick(b:Bool)->UInt64{if b{return UInt64(1)}else{return UInt64(2)}}";
        assert_eq!(
            graph_request("return pick(value==UInt64(1)||check(value))", short, b"1"),
            (0, json(1))
        );
        assert_eq!(
            graph_request("return pick(value==UInt64(1)||check(value))", short, b"2"),
            (70, vec![])
        );
    }

    fn post_asm(port: u16, body: &str) -> String {
        let m = Manifest::parse(&POST_POLICY.replace("18089", &port.to_string())).unwrap();
        assembly_with_manifest(&post_source(port, body), Some(&m))
            .unwrap()
            .1
    }
    fn post_head(len: usize, extra: &str) -> Vec<u8> {
        format!("POST /number HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {len}\r\n{extra}\r\n").into_bytes()
    }
    fn post_line(json: &[u8]) -> Vec<u8> {
        let mut req = post_head(json.len(), "");
        req.extend_from_slice(json);
        req
    }
    fn post_request(
        body: &str,
        chunks: &[&[u8]],
        shutdown: bool,
        modify: impl FnOnce(String) -> String,
    ) -> (i32, Vec<u8>) {
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&modify(post_asm(port, body)));
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        for (i, b) in chunks.iter().enumerate() {
            if let Err(e) = s.write_all(b) {
                assert!(matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ));
                break;
            }
            if i + 1 < chunks.len() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        if shutdown {
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
        let mut out = vec![];
        match s.read_to_end(&mut out) {
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            Err(e) => panic!("{e}"),
        }
        (c.0.wait().unwrap().code().unwrap(), out)
    }
    #[test]
    fn native_post_exact_complete_body_and_handler_result() {
        for (n, want) in [(0, 0), (42, 84), (u64::MAX / 2, u64::MAX - 1)] {
            let body = format!("{{\"value\":{n}}}");
            assert_eq!(
                post_request(
                    "return value*UInt64(2)",
                    &[&post_line(body.as_bytes())],
                    true,
                    |a| a
                ),
                (0, json(want))
            );
        }
        assert_eq!(
            post_request(
                "return value",
                &[&post_line(b"{\"value\":18446744073709551615}")],
                false,
                clear_probe
            ),
            (0, json(u64::MAX))
        );
        assert_eq!(
            post_request(
                "return value+UInt64(1)",
                &[&post_line(b"{\"value\":18446744073709551615}")],
                true,
                clear_probe
            ),
            (70, vec![])
        );
        assert_eq!(
            post_request(
                "return UInt64(UInt8(value))",
                &[&post_line(b"{\"value\":256}")],
                true,
                |a| a
            ),
            (70, vec![])
        );
        let head = post_head(
            12,
            "User-Agent: fixture\r\nAccept: */*\r\nConnection: Close\r\n",
        );
        let chunks = [
            &head[..7],
            &head[7..head.len() - 1],
            &head[head.len() - 1..],
            b"{\"val".as_slice(),
            b"ue\":4",
            b"2}",
        ];
        assert_eq!(
            post_request("return value", &chunks, false, clear_probe),
            (0, json(42))
        );
        let raw=b"POST /number HTTP/1.1\r\nhOsT: 127.0.0.1\r\nCoNtEnT-TyPe:  application/json\r\nCONTENT-LENGTH:12\r\n\r\n{\"value\":42}";
        assert_eq!(
            post_request("return value", &[raw], false, |a| a),
            (0, json(42))
        );
        // Exact total request bound, including body, with multiple real reads.
        for total in [4096, 4097] {
            let value = b"{\"value\":42}";
            let base = post_head(value.len(), "User-Agent: x\r\n").len() + value.len();
            let extra = format!("User-Agent: x{}\r\n", "x".repeat(total - base));
            let mut req = post_head(value.len(), &extra);
            req.extend_from_slice(value);
            assert_eq!(req.len(), total);
            assert_eq!(
                post_request("return value", &[&req], true, |a| a),
                if total == 4096 {
                    (0, json(42))
                } else {
                    (76, vec![])
                }
            );
        }
    }
    #[test]
    fn native_post_header_and_json_fail_closed_before_trapping_handler() {
        let trap = "return value/UInt64(0)";
        let canonical = String::from_utf8(post_line(b"{\"value\":42}")).unwrap();
        for bad in [
            canonical.replace("POST", "GET"),
            canonical.replace("/number", "/number?value=42"),
            canonical.replace("Host: localhost\r\n", ""),
            canonical.replace("Host: localhost", "Host: evil.example"),
            canonical.replace("Host: localhost", "Host: localhost\r\nHOST: localhost"),
            canonical.replace("Content-Type: application/json\r\n", ""),
            canonical.replace("application/json", "Application/JSON"),
            canonical.replace("application/json", "application/json; charset=utf-8"),
            canonical.replace(
                "Content-Type: application/json",
                "Content-Type: application/json\r\ncontent-type: application/json",
            ),
            canonical.replace("Content-Length: 12\r\n", ""),
            canonical.replace("Content-Length: 12", "Content-Length: 012"),
            canonical.replace("Content-Length: 12", "Content-Length: +12"),
            canonical.replace("Content-Length: 12", "Content-Length: 12,12"),
            canonical.replace("Content-Length: 12", "Content-Length: 12 "),
            canonical.replace(
                "Content-Length: 12",
                "Content-Length: 12\r\ncontent-length: 12",
            ),
            canonical.replace("Content-Length: 12", "Content-Length: 11"),
            canonical.replace("Content-Length: 12", "Content-Length: 13"),
            canonical.replace("Content-Length: 12", "Content-Length: 31"),
            canonical.replace(
                "Content-Length: 12",
                "Transfer-Encoding: chunked\r\nContent-Length: 12",
            ),
            canonical.replace(
                "Content-Length: 12",
                "Expect: 100-continue\r\nContent-Length: 12",
            ),
            canonical.replace("Content-Length: 12", "X-Extra: 1\r\nContent-Length: 12"),
            canonical.replace("Content-Length: 12", "Content-Length:\t12"),
            canonical.replace("Content-Length: 12", "Content-Length: 10"),
            format!("{canonical}GET / HTTP/1.1\r\n\r\n"),
        ] {
            assert_eq!(
                post_request(trap, &[bad.as_bytes()], true, clear_probe),
                (76, vec![]),
                "{bad:?}"
            );
        }
        for body in [
            b"{\"value\":00}".as_slice(),
            b"{\"value\":01}",
            b"{\"value\":+1}",
            b"{\"value\":-1}",
            b"{\"value\":1.0}",
            b"{\"value\":1e1}",
            b"{\"value\":null}",
            b"{\"value\":true}",
            b"{\"value\":\"1\"}",
            b"{\"value\":18446744073709551616}",
            b"{\"value\":184467440737095516150}",
            b"{\"other\":42}",
            b"{\"value\":42 }",
            b"{ \"value\":42}",
            b"{\"value\": 42}",
            b"{\"value\":42, \"x\":0}",
            b"{\"value\":1,\"value\":2}",
            b"{\"value\":42}\n",
            b"{\"value\":\x004}",
            b"{\"value\":\xff4}",
            b"{\"value\":}",
            b"[]",
            b"",
        ] {
            assert_eq!(
                post_request(trap, &[&post_line(body)], true, clear_probe),
                (76, vec![]),
                "{body:?}"
            );
        }
        assert_eq!(
            post_request(trap, &[&canonical.as_bytes()], true, clear_probe),
            (70, vec![])
        );
    }
    #[test]
    fn native_post_no_response_until_body_and_single_receive_budget() {
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&post_asm(port, "return value*UInt64(2)"));
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        s.write_all(&post_head(12, "")).unwrap();
        s.write_all(b"{\"value\":4").unwrap();
        s.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
        let mut b = [0u8; 1];
        let e = s.read(&mut b).unwrap_err();
        assert!(matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        assert!(c.0.try_wait().unwrap().is_none());
        s.write_all(b"2}").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = vec![];
        s.read_to_end(&mut out).unwrap();
        assert_eq!((c.0.wait().unwrap().code(), out), (Some(0), json(84)));
        let header = post_head(12, "");
        assert_eq!(
            post_request("return value", &[&header], false, clear_probe),
            (75, vec![])
        );
        assert_eq!(
            post_request(
                "return value",
                &[&header, b"{\"value\":4"],
                true,
                clear_probe
            ),
            (76, vec![])
        );
        // Test-only reserve one read attempt, prove the header parser does not
        // reset the counter when body is pending (the actual production bound is16).
        assert_eq!(
            post_request("return value", &[&header], false, |a| {
                assert_eq!(
                    a.matches("  mov r13d, 16                    # bounded read attempts")
                        .count(),
                    1
                );
                // Distinct fault if we ever reach body progress with a reset
                // budget or exhaust before parsing the complete header.
                // Timeout alone would be an inadequate budget assertion.
                assert_eq!(a.matches(".Lpost_progress:\n").count(), 1);
                assert_eq!(a.matches(".Lhttp_read:\n").count(), 1);
                clear_probe(a.replacen(
                    "  mov r13d, 16                    # bounded read attempts",
                    "  mov r13d, 1",
                    1,
                ).replacen(".Lpost_progress:\n",
                    ".Lpost_progress:\n  test r13,r13\n  jz .Ltest_budget_zero\n  mov edi,106\n  jmp .Lexit\n.Ltest_budget_zero:\n",1)
                  .replacen(".Lhttp_read:\n",
                    ".Lhttp_read:\n  test r13,r13\n  jnz .Ltest_budget_read\n  cmp QWORD PTR [rip+.Lpost_expected],0\n  jne .Ltest_budget_read\n  mov edi,106\n  jmp .Lexit\n.Ltest_budget_read:\n",1))
            }),
            (75, vec![])
        );
    }
    #[test]
    fn actual_post_kernel_denies_wrong_fd_count_pointer_and_send() {
        let asm = post_asm(12345, "return value");
        let addr = asm
            .lines()
            .find(|s| s.starts_with("  .byte ") && s.ends_with(", 127, 0, 0, 1"))
            .unwrap();
        let asm = asm.replacen(addr, "  .byte 0, 0, 127, 0, 0, 1", 1);
        for probe in [
            "mov eax,45\n mov edi,3\n lea rsi,[rip+.Lrecv_chunk]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrequest]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrecv_chunk]\n mov rdx,0x100000200\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Luint_response]\n mov edx,1\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,2049\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,1\n mov edi,1",
        ] {
            let mark=".Laccept_next:\n";
            assert_eq!(asm.matches(mark).count(),1);
            let (_d,x)=compile(&asm.replacen(mark,&format!("{mark}{probe}\n syscall\n"),1));
            let o=Command::new(x).stdin(Stdio::null()).output().unwrap();
            assert_eq!(o.status.signal(),Some(31),"{probe}: {o:?}");assert!(o.stdout.is_empty());
        }
    }

    fn pair_asm(port: u16, handler: &str) -> String {
        let m = Manifest::parse(&PAIR_POLICY.replace("18090", &port.to_string())).unwrap();
        assembly_with_manifest(&pair_source(port, handler), Some(&m))
            .unwrap()
            .1
    }
    fn pair_request(
        handler: &str,
        chunks: &[&[u8]],
        shutdown: bool,
        modify: impl FnOnce(String) -> String,
    ) -> (i32, Vec<u8>) {
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&modify(pair_asm(port, handler)));
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        for (i, b) in chunks.iter().enumerate() {
            if let Err(e) = s.write_all(b) {
                assert!(matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                ));
                break;
            }
            if i + 1 < chunks.len() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        if shutdown {
            let _ = s.shutdown(std::net::Shutdown::Write);
        }
        let mut out = vec![];
        match s.read_to_end(&mut out) {
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => (),
            Err(e) => panic!("{e}"),
        }
        (c.0.wait().unwrap().code().unwrap(), out)
    }
    fn pair_body(left: u64, right: u64) -> Vec<u8> {
        format!("{{\"left\":{left},\"right\":{right}}}").into_bytes()
    }
    #[test]
    fn native_pair_actual_named_abi_each_boundary_and_checked_arithmetic() {
        assert_eq!(pair_body(0, 0).len(), 20);
        assert_eq!(pair_body(u64::MAX, u64::MAX).len(), 58);
        for (a, b, want) in [
            (0, 0, 0),
            (42, 13, 29),
            (u64::MAX, 0, u64::MAX),
            (u64::MAX, u64::MAX, 0),
            (u64::MAX, 1, u64::MAX - 1),
        ] {
            assert_eq!(
                pair_request(
                    "return left-right",
                    &[&post_line(&pair_body(a, b))],
                    true,
                    clear_probe
                ),
                (0, json(want))
            );
        }
        for (a, b, want) in [(0, u64::MAX, u64::MAX), (1, 0, 0), (11, 9, 9)] {
            assert_eq!(
                pair_request(
                    "return right",
                    &[&post_line(&pair_body(a, b))],
                    true,
                    clear_probe
                ),
                (0, json(want))
            );
        }
        assert_eq!(
            pair_request(
                "return left*UInt64(10)+right",
                &[&post_line(&pair_body(4, 2))],
                true,
                |a| a
            ),
            (0, json(42))
        );
        for (handler, a, b) in [
            ("return left-right", 0, 1),
            ("return left+right", u64::MAX, 1),
            ("return left/right", 5, 0),
            ("return UInt64(UInt8(right))", 0, 256),
        ] {
            assert_eq!(
                pair_request(handler, &[&post_line(&pair_body(a, b))], true, clear_probe),
                (70, vec![])
            );
        }
        let body = pair_body(u64::MAX, u64::MAX);
        let head = post_head(body.len(), "");
        let chunks = [
            &head[..7],
            &head[7..head.len() - 1],
            &head[head.len() - 1..],
            &body[..8],
            &body[8..28],
            &body[28..37],
            &body[37..57],
            &body[57..],
        ];
        assert_eq!(
            pair_request("return left-right", &chunks, false, clear_probe),
            (0, json(0))
        );
    }
    #[test]
    fn native_pair_invalid_second_value_or_shape_never_calls_trapping_handler() {
        let trap = "return left/UInt64(0)";
        for body in [
            b"{\"right\":1,\"left\":2}".as_slice(),
            b"{\"left\":1,\"left\":2}",
            b"{\"left\":1,\"right\":2,\"right\":3}",
            b"{\"left\":1,\"right\":2,\"x\":3}",
            b"{\"Left\":1,\"right\":2}",
            b"{\"left\":1,\"Right\":2}",
            b"{\"left\":1}",
            b"{\"right\":2}",
            b"{\"value\":1}",
            b"{}",
            b"{\"left\":01,\"right\":2}",
            b"{\"left\":1,\"right\":02}",
            b"{\"left\":00,\"right\":2}",
            b"{\"left\":1,\"right\":00}",
            b"{\"left\":+1,\"right\":2}",
            b"{\"left\":1,\"right\":-2}",
            b"{\"left\":18446744073709551616,\"right\":2}",
            b"{\"left\":1,\"right\":18446744073709551616}",
            b"{\"left\":111111111111111111111,\"right\":0}",
            b"{\"left\":1,\"right\":111111111111111111111}",
            b"{\"left\":1,\"right\":2.0}",
            b"{\"left\":1.0,\"right\":2}",
            b"{\"left\":1,\"right\":2e0}",
            b"{\"left\":1,\"right\":\"2\"}",
            b"{\"left\":1,\"right\":null}",
            b"{\"left\":true,\"right\":2}",
            b"{\"left\":1,\"right\":2 }",
            b"{\"left\":1, \"right\":2}",
            b"{\"left\": 1,\"right\":2}",
            b"{\"left\":1,\"right\": 2}",
            b"{\"left\":1,\"right\":2}\n",
            b"{\"left\":1,\"right\":2}\x00",
            b"{\"left\":1,\"right\":\xff}",
            b"{\"left\":\xff,\"right\":2}",
            b"{\"left\":1,\"right\":}",
            b"{\"left\":,\"right\":2}",
            b"{\"left\":1,\"right\":2]",
            b"{\"left\":1,\"right\":2",
            b"{\"left\":1,\"right\":2}}",
        ] {
            assert_eq!(
                pair_request(trap, &[&post_line(body)], true, clear_probe),
                (76, vec![]),
                "{body:?}"
            );
        }
        assert_eq!(
            pair_request(trap, &[&post_line(&pair_body(1, 2))], true, clear_probe),
            (70, vec![])
        );
    }
    #[test]
    fn native_pair_exact_shared_headers_complete_body_and_budget() {
        let body = pair_body(42, 13);
        let canonical = String::from_utf8(post_line(&body)).unwrap();
        let trap = "return left/UInt64(0)";
        for bad in [
            canonical.replace("Host: localhost\r\n", ""),
            canonical.replace("Host: localhost", "Host: other"),
            canonical.replace("Content-Type: application/json\r\n", ""),
            canonical.replace("application/json", "application/json; charset=utf-8"),
            canonical.replace("Content-Length: 22", "Content-Length: 022"),
            canonical.replace("Content-Length: 22", "Content-Length: 19"),
            canonical.replace("Content-Length: 22", "Content-Length: 59"),
            canonical.replace("Content-Length: 22", "Content-Length: 21"),
            canonical.replace("Content-Length: 22", "Content-Length: 23"),
            canonical.replace(
                "Content-Length: 22",
                "Content-Length: 22\r\nContent-Length: 22",
            ),
            canonical.replace(
                "Content-Length: 22",
                "Transfer-Encoding: chunked\r\nContent-Length: 22",
            ),
            canonical.replace(
                "Content-Length: 22",
                "Expect: 100-continue\r\nContent-Length: 22",
            ),
            format!("{canonical}GET / HTTP/1.1\r\n\r\n"),
        ] {
            assert_eq!(
                pair_request(trap, &[bad.as_bytes()], true, clear_probe),
                (76, vec![]),
                "{bad:?}"
            );
        }
        assert_eq!(body.len(), 22);
        for total in [4096, 4097] {
            let base = post_head(body.len(), "User-Agent: x\r\n").len() + body.len();
            let extra = format!("User-Agent: x{}\r\n", "x".repeat(total - base));
            let mut req = post_head(body.len(), &extra);
            req.extend_from_slice(&body);
            assert_eq!(req.len(), total);
            assert_eq!(
                pair_request("return left-right", &[&req], true, clear_probe),
                if total == 4096 {
                    (0, json(29))
                } else {
                    (76, vec![])
                }
            );
        }
        let held = reserve();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&pair_asm(port, "return left-right"));
        drop(held);
        let mut c = start(&x);
        let mut s = connect(&mut c, port);
        s.write_all(&post_head(body.len(), "")).unwrap();
        s.write_all(&body[..body.len() - 1]).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(30))).unwrap();
        let mut b = [0u8; 1];
        let e = s.read(&mut b).unwrap_err();
        assert!(matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        assert!(c.0.try_wait().unwrap().is_none());
        s.write_all(&body[body.len() - 1..]).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = vec![];
        s.read_to_end(&mut out).unwrap();
        assert_eq!((c.0.wait().unwrap().code(), out), (Some(0), json(29)));
        let head = post_head(body.len(), "");
        assert_eq!(
            pair_request("return left-right", &[&head], false, clear_probe),
            (75, vec![])
        );
        assert_eq!(
            pair_request(
                "return left-right",
                &[&head, &body[..body.len() - 1]],
                true,
                clear_probe
            ),
            (76, vec![])
        );
        // Distinct sentinel proves header parse actually reached body progress
        // with the original exhausted shared receive counter.
        assert_eq!(
            pair_request("return left-right", &[&head], false, |a| {
                assert_eq!(
                    a.matches("  mov r13d, 16                    # bounded read attempts")
                        .count(),
                    1
                );
                assert_eq!(a.matches(".Lpost_progress:\n").count(), 1);
                assert_eq!(a.matches(".Lhttp_read:\n").count(), 1);
                clear_probe(a.replacen("  mov r13d, 16                    # bounded read attempts","  mov r13d, 1",1)
                .replacen(".Lpost_progress:\n",".Lpost_progress:\n  test r13,r13\n  jz .Ltest_budget_zero\n  mov edi,106\n  jmp .Lexit\n.Ltest_budget_zero:\n",1)
                .replacen(".Lhttp_read:\n",".Lhttp_read:\n  test r13,r13\n  jnz .Ltest_budget_read\n  cmp QWORD PTR [rip+.Lpost_expected],0\n  jne .Ltest_budget_read\n  mov edi,106\n  jmp .Lexit\n.Ltest_budget_read:\n",1))
            }),
            (75, vec![])
        );
    }
    #[test]
    fn actual_pair_post_kernel_denies_bad_socket_arguments_and_file_authority() {
        let asm = pair_asm(12345, "return left-right");
        let addr = asm
            .lines()
            .find(|s| s.starts_with("  .byte ") && s.ends_with(", 127, 0, 0, 1"))
            .unwrap();
        let asm = asm.replacen(addr, "  .byte 0, 0, 127, 0, 0, 1", 1);
        for probe in [
            "mov eax,45\n mov edi,3\n lea rsi,[rip+.Lrecv_chunk]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lpost_left]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrecv_chunk]\n mov rdx,0x100000200\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lpost_left]\n mov edx,8\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,2049\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,1\n mov edi,1","mov eax,41\n mov edi,16\n mov esi,3\n xor edx,edx",
        ]{
            let mark=".Laccept_next:\n";assert_eq!(asm.matches(mark).count(),1);
            let (_d,x)=compile(&asm.replacen(mark,&format!("{mark}{probe}\n syscall\n"),1));
            let o=Command::new(x).stdin(Stdio::null()).output().unwrap();
            assert_eq!(o.status.signal(),Some(31),"{probe}: {o:?}");assert!(o.stdout.is_empty());
        }
    }
}
