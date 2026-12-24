use xeo_compiler::{assembly_with_manifest, check_with_manifest, manifest::Manifest};
const SOURCE: &str = include_str!("../../examples/http_text_query/serve.xeo");
const POLICY: &str = include_str!("../../examples/http_text_query/xeo.toml");
fn manifest() -> Manifest {
    Manifest::parse(POLICY).unwrap()
}
#[test]
fn exact_query_authority_and_unconditional_fixed_field() {
    let m = manifest();
    let (ir, asm) = assembly_with_manifest(SOURCE, Some(&m)).unwrap();
    let listener = ir.listener.unwrap();
    assert!(listener.text_query && listener.http && listener.payload.is_empty() && !ir.stdout);
    assert!(asm.contains(".Lquery_decode:"));
    assert!(check_with_manifest(SOURCE, None).is_err());
    for s in [
        SOURCE.replace("import std.web", "import std.net"),
        SOURCE.replace("18086", "18087"),
        SOURCE.replace("\"value\"", "\"other\""),
        SOURCE.replace("\"value\"", "value"),
        SOURCE.replace("\"value\"", "\"value\",\"extra\""),
        SOURCE.replace(", \"value\"", ""),
        SOURCE.replace("web.serveTextQuery", "web.serve"),
        SOURCE.replace("web.serveTextQuery", "web.serveAsset"),
        SOURCE.replace(
            "web.serveTextQuery(18086, \"value\")",
            "if true {web.serveTextQuery(18086,\"value\")}",
        ),
        SOURCE.replace(
            "web.serveTextQuery(18086, \"value\")",
            "let a=18086 web.serveTextQuery(a,\"value\")",
        ),
        SOURCE.replace(
            "web.serveTextQuery(18086, \"value\")",
            "web.serveTextQuery(18086,\"value\") web.serveTextQuery(18086,\"value\")",
        ),
        format!("import std.io {SOURCE}"),
        format!("import std.input {SOURCE}"),
        format!("import std.secret {SOURCE}"),
        format!("import std.html {SOURCE}"),
        format!("import std.heap {SOURCE}"),
        format!("import std.gc {SOURCE}"),
        format!("{SOURCE} fn other(){{}}"),
    ] {
        assert!(check_with_manifest(&s, Some(&m)).is_err(), "accepted: {s}");
    }
    let ordinary =
        Manifest::parse("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[18086]").unwrap();
    assert!(check_with_manifest(SOURCE, Some(&ordinary)).is_err());
    assert!(check_with_manifest(
        "import std.web fn main(){web.serve(18086,\"hello\")}",
        Some(&ordinary)
    )
    .is_ok());
    assert!(check_with_manifest(
        "import std.web fn main(){web.serve(18086,\"hello\")}",
        Some(&m)
    )
    .is_err());
    assert!(check_with_manifest("fn main(){}", Some(&m))
        .unwrap()
        .listener
        .is_none());
    for policy in [
        "[web.text_query]\nformat=\"percent-ascii-html-text-v1\"",
        "[network.inbound]\ntcp=[18086]\n[web.text_query]",
        "[network.inbound]\ntcp=[18086]\n[web.text_query]\nformat=\"utf8\"",
        "[network.inbound]\ntcp=[18086]\n[web.text_query]\nformat=\"percent-ascii-html-text-v1\"\nformat=\"percent-ascii-html-text-v1\"",
        "[network.inbound]\ntcp=[18086]\n[web.text_query]\nformat=\"percent-ascii-html-text-v1\"\n[console]\nstdout=true",
        "[network.inbound]\ntcp=[18086]\n[web.text_query]\nformat=\"percent-ascii-html-text-v1\"\n[html.text]\nformat=\"printable-ascii-escape-v1\"",
    ]{assert!(Manifest::parse(&format!("[security]\ndefault=\"deny\"\n{policy}")).is_err());}
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod native {
    use super::*;
    use std::{
        fs,
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        os::unix::process::ExitStatusExt,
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
                "xeo-http-query-{}-{}",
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
    fn code(port: u16) -> String {
        let m = Manifest::parse(&POLICY.replace("18086", &port.to_string())).unwrap();
        assembly_with_manifest(&SOURCE.replace("18086", &port.to_string()), Some(&m))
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
    fn test_request(chunks: &[&[u8]], modify: impl FnOnce(String) -> String) -> (i32, Vec<u8>) {
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&modify(code(port)));
        drop(held);
        let mut child = start(&x);
        let mut s = connect(&mut child, port);
        for (i, c) in chunks.iter().enumerate() {
            s.write_all(c).unwrap();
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
        let status = child.0.wait().unwrap();
        (status.code().unwrap(), out)
    }
    fn line(target: &[u8]) -> Vec<u8> {
        [
            b"GET ".as_slice(),
            target,
            b" HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ]
        .concat()
    }
    fn escape(bytes: &[u8]) -> Vec<u8> {
        let mut v = vec![];
        for &c in bytes {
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
    fn percent(bytes: &[u8]) -> Vec<u8> {
        bytes
            .iter()
            .flat_map(|b| format!("%{b:02X}").into_bytes())
            .collect()
    }
    fn response(decoded: &[u8]) -> Vec<u8> {
        let body=[b"<!doctype html><html><head><meta charset=\"utf-8\"><title>Xeo text</title></head><body><p>".as_slice(),&escape(decoded),b"</p></body></html>"].concat();
        [format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nContent-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\nX-Content-Type-Options: nosniff\r\n\r\n",body.len()).as_bytes(),&body].concat()
    }
    #[test]
    fn actual_exact_percent_decoding_text_template_length_and_fragmentation() {
        let all: Vec<_> = (32..127).collect();
        let raw = b"AZaz09-._~";
        let attack = b"</p><script>alert(\"x\")</script> & '";
        for (encoded, decoded) in [
            (vec![], vec![]),
            (raw.to_vec(), raw.to_vec()),
            (percent(&all), all),
            (percent(attack), attack.to_vec()),
            (b"%253C%2526%2522".to_vec(), b"%3C%26%22".to_vec()),
            (b"%41%2B%3D%26".to_vec(), b"A+=&".to_vec()),
            (percent(&[b'"'; 128]), vec![b'"'; 128]),
            (vec![b'A'; 128], vec![b'A'; 128]),
        ] {
            let request = line(&[b"/text?value=".as_slice(), &encoded].concat());
            let (rc, out) = test_request(&[&request], |a| a);
            assert_eq!(rc, 0);
            assert_eq!(out, response(&decoded));
        }
        let a = b"GET /text?value=%3";
        let b = b"Ctag%3E%26 HTTP/1.1\r\nHo";
        let c = b"st: localhost\r\nConnection: close\r\n\r\n";
        let (rc, out) = test_request(&[a, b, c], |a| a);
        assert_eq!(rc, 0);
        assert_eq!(out, response(b"<tag>&"));
        // Header allowlist is shared with existing listener, including case-insensitive names.
        let req=b"GET /text?value=hello HTTP/1.1\r\nhOsT: localhost\r\nUser-Agent: test\r\nAccept: text/html\r\nConnection: close\r\n\r\n";
        let (rc, out) = test_request(&[req], |a| a);
        assert_eq!(rc, 0);
        assert_eq!(out, response(b"hello"));
    }
    #[test]
    fn actual_malformed_query_headers_body_and_observed_pipelining_no_response() {
        for target in [
            b"/".as_slice(),
            b"/other?value=x",
            b"/text",
            b"/text?Value=x",
            b"/text?value",
            b"/text?value=x&value=y",
            b"/text?value=x=y",
            b"/text?value=x+y",
            b"/text?value=x#y",
            b"/text?value=x?y",
            b"/text?value=<script>",
            b"/text?value=%",
            b"/text?value=%A",
            b"/text?value=%GG",
            b"/text?value=%3c",
            b"/text?value=%00",
            b"/text?value=%1F",
            b"/text?value=%7F",
            b"/text?value=%80",
            b"/text?value=%FF",
            b"/text?value=hi\xff",
        ] {
            let (rc, out) = test_request(&[&line(target)], |a| a);
            assert_eq!((rc, out), (76, vec![]), "{target:?}");
        }
        for target in [
            [b"/text?value=".as_slice(), &vec![b'A'; 129]].concat(),
            [b"/text?value=".as_slice(), &percent(&[b'"'; 129])].concat(),
            [b"/text?value=".as_slice(), &[b'A'; 127], b"%00"].concat(),
        ] {
            assert_eq!(test_request(&[&line(&target)], |a| a), (76, vec![]));
        }
        for req in [
            b"POST /text?value=x HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
            b"GET /text?value=x HTTP/1.0\r\nHost: localhost\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\nHost: example.com\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\nHOST: localhost\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\nx",
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\n\r\nGET /text?value=y HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\n\r\nx",
        ]{assert_eq!(test_request(&[req],|a|a),(76,vec![]));}
        let huge = [
            b"GET /text?value=x HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ".as_slice(),
            &vec![b'X'; 4100],
            b"\r\n\r\n",
        ]
        .concat();
        assert_eq!(test_request(&[&huge], |a| a), (76, vec![]));
    }
    #[test]
    fn actual_bind_conflict_and_read_timeout_and_nx_maps() {
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&code(port));
        let out = Command::new(&x).stdin(Stdio::null()).output().unwrap();
        assert_eq!(out.status.code(), Some(125));
        assert!(out.stdout.is_empty());
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        let (_d, x) = compile(&code(port));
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
    fn verify_cleared_at_exit(asm: String) -> String {
        let marker="  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n  xor eax, eax\n  rep stosb\n  mov edi, r8d\n";
        assert_eq!(asm.matches(marker).count(), 1);
        asm.replacen(marker,"  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n  xor eax, eax\n  rep stosb\n  lea rsi,[rip+.Lrequest]\n  mov ecx, OFFSET FLAT:.Lquery_clear_bytes\n.Ltest_query_clear:\n  cmp BYTE PTR [rsi],0\n  jne .Ltest_query_clear_failed\n  inc rsi\n  loop .Ltest_query_clear\n  jmp .Ltest_query_clear_ok\n.Ltest_query_clear_failed:\n  mov r8d,106\n.Ltest_query_clear_ok:\n  mov edi, r8d\n",1)
    }
    #[test]
    fn actual_private_query_buffers_cleared_before_exit() {
        assert_eq!(
            test_request(
                &[&line(b"/text?value=%3Ctag%3E%26")],
                verify_cleared_at_exit
            ),
            (0, response(b"<tag>&"))
        );
        assert_eq!(
            test_request(
                &[&line(b"/text?value=%3Ctag%3E%00")],
                verify_cleared_at_exit
            ),
            (76, vec![])
        );
    }
    #[test]
    fn actual_partial_send_progress_and_forced_transport_failure() {
        let request = line(b"/text?value=%3Ctag%3E%26");
        let mark = "  mov r10d, 0x4000\n  xor r8d, r8d\n  xor r9d, r9d\n  syscall\n  cmp rax, -11";
        for fail in [false, true] {
            let expected = response(b"<tag>&");
            let (rc, out) = test_request(&[&request], |asm| {
                let asm = verify_cleared_at_exit(asm);
                assert_eq!(asm.matches(mark).count(), 1);
                let retry = if fail {
                    "  mov rax,-32\n  jmp .Ltest_send_status\n"
                } else {
                    "  syscall\n  jmp .Ltest_send_status\n"
                };
                asm.replacen(mark,&format!("  mov r10d,0x4000\n  xor r8d,r8d\n  xor r9d,r9d\n  cmp QWORD PTR [rip+.Ltest_send_once],0\n  jne .Ltest_send_remainder\n  mov QWORD PTR [rip+.Ltest_send_once],1\n  mov edx,7\n  syscall\n  jmp .Ltest_send_status\n.Ltest_send_remainder:\n{retry}.Ltest_send_status:\n  cmp rax,-11"),1).replacen(".Lquery_response_end:",".Lquery_response_end:\n.Ltest_send_once: .zero 8",1)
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
    fn kernel_filter_exact_query_socket_argument_scope() {
        let asm = code(12345);
        // Test-only kernel-assigned port for probes that never need a client,
        // avoiding a collision with any actual approved loopback listener.
        let addr = asm
            .lines()
            .find(|s| s.starts_with("  .byte ") && s.ends_with(", 127, 0, 0, 1"))
            .unwrap();
        let asm = asm.replacen(addr, "  .byte 0, 0, 127, 0, 0, 1", 1);
        for body in [
            "mov eax,45\n mov edi,3\n lea rsi,[rip+.Lrecv_chunk]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrecv_chunk+1]\n mov edx,512\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,45\n mov edi,4\n lea rsi,[rip+.Lrecv_chunk]\n mov rdx,0x100000200\n xor r10d,r10d\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lquery_response]\n mov edx,1\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov rdi,0x100000004\n lea rsi,[rip+.Lsend_chunk]\n mov edx,1\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,2049\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,0\n mov r10d,0x4000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,44\n mov edi,4\n lea rsi,[rip+.Lsend_chunk]\n mov edx,1\n mov r10,0x100004000\n xor r8d,r8d\n xor r9d,r9d",
            "mov eax,7\n lea rdi,[rip+.Lpollfd]\n mov esi,1\n mov edx,501",
            "mov eax,288\n mov edi,3\n xor esi,esi\n xor edx,edx\n mov r10d,0",
            "mov eax,0\n xor edi,edi","mov eax,1\n mov edi,1","mov eax,2\n xor edi,edi","mov eax,9\n xor edi,edi","mov eax,59\n xor edi,edi","mov eax,135\n xor edi,edi",
        ] {
            let mark=".Laccept_next:\n";assert_eq!(asm.matches(mark).count(),1);
            let(_d,x)=compile(&asm.replacen(mark,&format!("{mark}{body}\n syscall\n"),1));let out=Command::new(x).stdin(Stdio::null()).output().unwrap();assert_eq!(out.status.signal(),Some(31),"{body}: {out:?}");assert!(out.stdout.is_empty());
        }
    }
}
