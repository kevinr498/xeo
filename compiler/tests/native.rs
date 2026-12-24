#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::os::unix::process::ExitStatusExt;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
use xeo_compiler::assembly;
static NEXT: AtomicUsize = AtomicUsize::new(0);
// Do not let another native fixture acquire a port while a generated server
// is assembling/linking or while a fixture's client connection is active.
static NETWORK_FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());
// Rust's parallel test threads share this process's descriptors. Even with
// CLOEXEC, a concurrent fork can temporarily retain a just-released listener
// reservation until its child execs. Serialize *all* child creation in this
// test binary, including release+spawn, not merely network-test bodies.
static PROCESS_SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());
// Reserve outside the host's outbound ephemeral source-port range. A
// dropped bind(0) reservation can otherwise be claimed immediately by an
// unrelated outbound connection (including another test's loopback client).
static NEXT_PORT: AtomicUsize = AtomicUsize::new(0);
// Reserve with the same socket semantics as the Xeo runtime. Rust's
// TcpListener::bind may request SO_REUSEADDR; that can reserve a port in
// TIME_WAIT which the generated server (without REUSEADDR) cannot bind.
fn raw_reservation(port: u16) -> std::io::Result<std::net::TcpListener> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn bind(fd: i32, address: *const u8, len: u32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
    }
    // Linux AF_INET, SOCK_STREAM|SOCK_CLOEXEC; no SO_REUSEADDR.
    let fd = unsafe { socket(2, 0x80001, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd was returned by socket and is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut address = [0u8; 16];
    address[..2].copy_from_slice(&2u16.to_ne_bytes());
    address[2..4].copy_from_slice(&port.to_be_bytes());
    address[4..8].copy_from_slice(&[127, 0, 0, 1]);
    // SAFETY: fixed 16-byte sockaddr_in, valid descriptor and exact length.
    if unsafe { bind(fd.as_raw_fd(), address.as_ptr(), 16) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { listen(fd.as_raw_fd(), 1) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(std::net::TcpListener::from(fd))
}
fn reserve_test_port() -> std::net::TcpListener {
    let range = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .expect("read ephemeral port range");
    let bounds = range
        .split_whitespace()
        .map(|v| v.parse::<u16>().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(bounds.len(), 2);
    for _ in 0..64000 {
        let candidate = 1024
            + (std::process::id() as usize * 997 + NEXT_PORT.fetch_add(1, Ordering::Relaxed))
                % 64512;
        let port = candidate as u16;
        if (bounds[0]..=bounds[1]).contains(&port) {
            continue;
        }
        if let Ok(reservation) = raw_reservation(port) {
            return reservation;
        }
    }
    panic!("no available non-ephemeral loopback fixture port");
}
thread_local! {
    static RESERVED_PORT: std::cell::RefCell<Option<std::net::TcpListener>> = const { std::cell::RefCell::new(None) };
}
fn release_reserved_port() {
    RESERVED_PORT.with(|slot| {
        if let Some(reservation) = slot.borrow_mut().take() {
            let port = reservation.local_addr().unwrap().port();
            drop(reservation);
            // Another concurrently forked test subprocess can retain the
            // CLOEXEC fd until exec. Wait for exact no-reuse bind availability.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                match raw_reservation(port) {
                    Ok(ready) => {
                        drop(ready);
                        break;
                    }
                    Err(e)
                        if e.raw_os_error() == Some(98) && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(2))
                    }
                    Err(e) => panic!("fixture reservation {port} not released: {e}"),
                }
            }
        }
    });
}
struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "xeo-native-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn link_asm(text: &str) -> (Dir, PathBuf) {
    let dir = Dir::new();
    let a = dir.0.join("a.s");
    let o = dir.0.join("a.o");
    let exe = dir.0.join("native");
    fs::write(&a, text).unwrap();
    let _spawn_guard = PROCESS_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    let r = Command::new("as")
        .arg("--64")
        .arg("-o")
        .arg(&o)
        .arg(&a)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let r = Command::new("ld")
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
        .arg(&exe)
        .arg(&o)
        .output()
        .unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    (dir, exe)
}
fn run_asm(text: &str) -> Output {
    let (_dir, exe) = link_asm(text);
    let child = {
        let _spawn_guard = PROCESS_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        release_reserved_port();
        Command::new(&exe)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}
fn run(s: &str) -> Output {
    run_asm(&assembly(s).unwrap().1)
}
#[test]
fn actual_native_values_and_control_flow() {
    let s = r#"import std.io
        fn six(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int)->Int{return a+2*b+3*c+4*d+5*e+6*f}
        fn twice(n:Int)->Int{return n*2}
        fn text(a:Bool)->String {if a{return "café 🌊"}else{return "else"}}
        fn main(){
            io.println(six(1,twice(1),3,4,5,6))
            io.println(10 + twice(twice(5)))
            io.println(-9223372036854775808)
            io.println(9223372036854775807)
            io.println(-9/2)
            io.println(-9%2)
            io.println(0)
            io.println(1<2 && !(1==2))
            io.println(false && (1/0==0))
            io.println(true || (1/0==0))
            io.println(text(true))
            io.println("")
            var i=0
            while i<3{io.println(i) i+=1}
        }"#;
    let out = run(s);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(String::from_utf8(out.stdout).unwrap(),"91\n30\n-9223372036854775808\n9223372036854775807\n-4\n-1\n0\ntrue\nfalse\ntrue\ncafé 🌊\n\n0\n1\n2\n");
}
#[test]
fn overflow_and_division_trap() {
    for expr in [
        "9223372036854775807+1",
        "-9223372036854775808-1",
        "9223372036854775807*2",
        "-(-9223372036854775808)",
        "1/0",
        "1%0",
        "-9223372036854775808 / -1",
        "-9223372036854775808 % -1",
    ] {
        let out = run(&format!("import std.io fn main(){{io.println({expr})}}"));
        assert_eq!(out.status.code(), Some(70), "{expr}: {:?}", out.status);
        assert!(out.stdout.is_empty(), "{expr}");
    }
}
#[test]
fn generated_policy_allows_stdout_or_exit_only() {
    assert_eq!(
        run("import std.io fn main(){io.println(\"allowed\")}").stdout,
        b"allowed\n"
    );
    assert!(run("fn main(){}").status.success());
}
// Test-only harness replaces the call into already generated safe Xeo code.
// There is no source-level assembly escape hatch. Each test runs the actual
// production startup/filter bytes generated for that specific import policy.
fn test_injected_syscall(stdout_authorized: bool, instructions: &str) -> Output {
    let s = if stdout_authorized {
        "import std.io fn main(){}"
    } else {
        "fn main(){}"
    };
    let asm = assembly(s).unwrap().1;
    let needle = "  call .Lfn0";
    assert_eq!(asm.matches(needle).count(), 1);
    run_asm(&asm.replace(needle, instructions))
}
#[test]
fn policy_rejects_socket_openat_getpid_and_x32() {
    for nr in [41, 257, 39, 0x40000001] {
        let out = test_injected_syscall(
            true,
            &format!("  mov eax, {nr}\n  xor edi, edi\n  xor esi, esi\n  xor edx, edx\n  syscall"),
        );
        assert_eq!(
            out.status.signal(),
            Some(31),
            "syscall {nr}: {:?}",
            out.status
        );
    }
}
#[test]
fn policy_rejects_other_fd_and_ungranted_stdout() {
    for (auth, fd_setup) in [
        (true, "mov edi, 2"),
        (true, "mov rdi, 4294967297"),
        (false, "mov edi, 1"),
    ] {
        let out = test_injected_syscall(
            auth,
            &format!("  mov eax, 1\n  {fd_setup}\n  xor esi, esi\n  xor edx, edx\n  syscall"),
        );
        assert_eq!(
            out.status.signal(),
            Some(31),
            "stdout={auth}, {fd_setup}: {:?}",
            out.status
        );
    }
}
#[test]
fn invalid_startup_configuration_fails_closed() {
    let original = assembly("import std.io fn main(){io.println(\"should not run\")}")
        .unwrap()
        .1;
    // Replace the invalid seccomp mode number (only test harness).
    let altered = original.replace("  mov esi, 2\n  lea rdx", "  mov esi, 99\n  lea rdx");
    assert_ne!(original, altered);
    let out = run_asm(&altered);
    assert_eq!(out.status.code(), Some(125));
    assert!(out.stdout.is_empty());
}

const WIDTHS: [(&str, bool, u8); 8] = [
    ("Int8", true, 8),
    ("Int16", true, 16),
    ("Int32", true, 32),
    ("Int64", true, 64),
    ("UInt8", false, 8),
    ("UInt16", false, 16),
    ("UInt32", false, 32),
    ("UInt64", false, 64),
];
fn limits(signed: bool, bits: u8) -> (i128, i128) {
    if signed {
        (-(1i128 << (bits - 1)), (1i128 << (bits - 1)) - 1)
    } else {
        (0, (1i128 << bits) - 1)
    }
}
fn in_range(value: i128, min: i128, max: i128) -> bool {
    value >= min && value <= max
}
fn boundary_values(min: i128, max: i128) -> Vec<i128> {
    let mut values = vec![min, min + 1, 0, 1, 2, max / 2, max - 1, max];
    if min < 0 {
        values.extend([-2, -1]);
    }
    values.sort_unstable();
    values.dedup();
    values
}
fn assert_native_batch(lines: &[(String, String)]) {
    for chunk in lines.chunks(64) {
        let mut src = String::from("import std.io fn main(){\n");
        let mut expected = String::new();
        for (expr, answer) in chunk {
            src.push_str("io.println(");
            src.push_str(expr);
            src.push_str(")\n");
            expected.push_str(answer);
            expected.push('\n');
        }
        src.push('}');
        let result = run(&src);
        assert!(
            result.status.success(),
            "native differential program failed: {:?}\n{src}",
            result.status
        );
        assert_eq!(
            String::from_utf8(result.stdout).unwrap(),
            expected,
            "\n{src}"
        );
    }
}
#[test]
fn all_widths_differential_valid_arithmetic_and_comparisons() {
    let mut lines = vec![];
    for (ty, signed, bits) in WIDTHS {
        let (min, max) = limits(signed, bits);
        let values = boundary_values(min, max);
        for &a in &values {
            lines.push((format!("{ty}({a})"), a.to_string()));
            for &b in &values {
                for (op, result) in [
                    ("+", a.checked_add(b)),
                    ("-", a.checked_sub(b)),
                    ("*", a.checked_mul(b)),
                    (
                        "/",
                        if signed && a == min && b == -1 {
                            None
                        } else {
                            a.checked_div(b)
                        },
                    ),
                    (
                        "%",
                        if signed && a == min && b == -1 {
                            None
                        } else {
                            a.checked_rem(b)
                        },
                    ),
                ] {
                    if let Some(v) = result.filter(|&v| in_range(v, min, max)) {
                        lines.push((format!("{ty}({a}){op}{ty}({b})"), v.to_string()));
                    }
                }
                for (op, value) in [
                    ("<", a < b),
                    ("<=", a <= b),
                    (">", a > b),
                    (">=", a >= b),
                    ("==", a == b),
                    ("!=", a != b),
                ] {
                    lines.push((format!("{ty}({a}){op}{ty}({b})"), value.to_string()));
                }
            }
        }
    }
    assert!(
        lines.len() > 3500,
        "too few generated cases: {}",
        lines.len()
    );
    eprintln!(
        "Native width arithmetic/comparison oracle cases: {}",
        lines.len()
    );
    assert_native_batch(&lines);
}
#[test]
fn all_widths_boundary_traps() {
    let mut expressions = vec![];
    for (ty, signed, bits) in WIDTHS {
        let (min, max) = limits(signed, bits);
        expressions.extend([
            format!("{ty}({max})+{ty}(1)"),
            format!("{ty}({min})-{ty}(1)"),
            format!("{ty}({max})*{ty}(2)"),
            format!("{ty}(1)/{ty}(0)"),
            format!("{ty}(1)%{ty}(0)"),
        ]);
        if signed {
            expressions.extend([
                format!("-{ty}({min})"),
                format!("{ty}({min})/{ty}(-1)"),
                format!("{ty}({min})%{ty}(-1)"),
                format!("{ty}({min})*{ty}(-1)"),
            ]);
        }
    }
    expressions.push("UInt64(4294967296)*UInt64(4294967296)".into());
    for expr in &expressions {
        let result = run(&format!("import std.io fn main(){{io.println({expr})}}"));
        assert_eq!(
            result.status.code(),
            Some(70),
            "{expr}: {:?}",
            result.status
        );
        assert!(result.stdout.is_empty(), "{expr}");
    }
    eprintln!("Native width arithmetic trap cases: {}", expressions.len());
}
#[test]
fn all_width_pairs_checked_dynamic_conversion() {
    let mut successful = 0;
    let mut failed = 0;
    for (from, fs, fb) in WIDTHS {
        let (fmin, fmax) = limits(fs, fb);
        for (to, ts, tb) in WIDTHS {
            let (tmin, tmax) = limits(ts, tb);
            let mut values = boundary_values(fmin, fmax);
            for v in [tmin - 1, tmin, tmin + 1, tmax - 1, tmax, tmax + 1] {
                if in_range(v, fmin, fmax) {
                    values.push(v)
                }
            }
            values.sort_unstable();
            values.dedup();
            let mut source =
                format!("import std.io fn cv(x:{from})->{to}{{return {to}(x)}} fn main(){{\n");
            let mut expected = String::new();
            for &v in &values {
                if in_range(v, tmin, tmax) {
                    source.push_str(&format!("io.println(cv({from}({v})))\n"));
                    expected.push_str(&format!("{v}\n"));
                    successful += 1;
                } else {
                    let fail=run(&format!("import std.io fn cv(x:{from})->{to}{{return {to}(x)}} fn main(){{io.println(cv({from}({v})))}}"));
                    assert_eq!(
                        fail.status.code(),
                        Some(70),
                        "{from}({v}) to {to}: {:?}",
                        fail.status
                    );
                    assert!(fail.stdout.is_empty());
                    failed += 1;
                }
            }
            source.push('}');
            let result = run(&source);
            assert!(
                result.status.success(),
                "{from} to {to}: {:?}",
                result.status
            );
            assert_eq!(
                String::from_utf8(result.stdout).unwrap(),
                expected,
                "{from} to {to}"
            );
        }
    }
    assert!(successful > 300 && failed > 100);
    eprintln!("Dynamic conversion oracle cases: {successful} accepted, {failed} trapped");
}
#[test]
fn nominal_values_survive_native_abi_and_contextual_literals() {
    let s = r#"import std.io
        type InvoiceId=distinct UInt64
        type Flag=distinct Bool
        type Label=distinct String
        fn identity(a:InvoiceId)->InvoiceId{return a}
        fn number(a:UInt64,b:UInt8,c:Int8,d:UInt64,e:Int16,f:UInt32)->UInt64{
            io.println(b) io.println(c) io.println(d) io.println(e) io.println(f) return a
        }
        fn max()->UInt64{return 18446744073709551615}
        fn main(){
            let id=identity(InvoiceId(max()))
            io.println(unwrap(id)) io.println(id==InvoiceId(18446744073709551615))
            io.println(id!=InvoiceId(0)) io.println(unwrap(Label("label"))) io.println(unwrap(Flag(true)))
            var n:UInt8=254 n+=1 io.println(n)
            io.println(1 + UInt32(10))
            io.println(number(18446744073709551615,255,-128,9223372036854775808,-32768,4294967295))
        }
    "#;
    let result = run(s);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(String::from_utf8(result.stdout).unwrap(),"18446744073709551615\ntrue\ntrue\nlabel\ntrue\n255\n11\n255\n-128\n9223372036854775808\n-32768\n4294967295\n18446744073709551615\n");
}

#[test]
fn aggregate_native_abi_copies_nested_and_returned_values() {
    let s = r#"import std.io
        type Id=distinct UInt64
        struct Label{value:String}
        struct Address{city:Label zip:UInt32}
        struct Customer{id:Id active:Bool address:Address}
        struct Pair{a:Int b:Int}
        struct Full{ a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int }
        fn customer(id:Id)->Customer{
            return Customer(address:Address(zip:12345,city:Label(value:"Virginia")),active:true,id:id)
        }
        fn address(c:Customer)->Address{return c.address}
        fn pair(a:Int,b:Int)->Pair{return Pair(b:b,a:a)}
        fn rec(n:Int)->Pair{
            if n==0{return Pair(a:0,b:1)}
            let previous=rec(n-1)
            return Pair(a:previous.a+1,b:previous.b*2)
        }
        fn change(p:Pair)->Pair{
            var local=p
            local=Pair(a:99,b:100)
            return local
        }
        fn five(a:Pair,b:Int,c:Pair,d:UInt64,e:Pair)->Pair{
            io.println(b) io.println(d)
            return Pair(a:a.a+c.a+e.a,b:a.b+c.b+e.b)
        }
        fn six(a:Pair,b:Pair,c:Pair,d:Pair,e:Pair,f:Pair)->Int{
            return a.a+2*b.a+3*c.a+4*d.a+5*e.a+6*f.a
        }
        fn full()->Full{return Full(h:8,g:7,f:6,e:5,d:4,c:3,b:2,a:1)}
        fn main(){
            let c=customer(Id(18446744073709551615))
            io.println(unwrap(c.id)) io.println(c.active)
            io.println(customer(Id(1)).address.city.value)
            io.println(address(c).zip)
            let p=pair(1,2)
            let other=change(p)
            io.println(p.a) io.println(other.a)
            var a=p
            let snapshot=a
            a=a
            a=change(a)
            io.println(snapshot.b) io.println(a.b)
            let r=rec(6)
            io.println(r.a) io.println(r.b)
            let merged=five(pair(1,2),5,pair(3,4),18446744073709551615,pair(5,6))
            io.println(merged.a) io.println(merged.b)
            io.println(six(pair(1,0),pair(2,0),pair(3,0),pair(4,0),pair(5,0),pair(6,0)))
            io.println(full().h)
            var state=Pair(a:0,b:1)
            var i=0
            while i<4{state=Pair(a:state.a+1,b:state.b*2) i+=1}
            io.println(state.a) io.println(state.b)
        }
    "#;
    let result = run(s);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(String::from_utf8(result.stdout).unwrap(),"18446744073709551615\ntrue\nVirginia\n12345\n1\n99\n2\n100\n6\n64\n5\n18446744073709551615\n9\n12\n91\n8\n4\n16\n");
}
#[test]
fn constructor_and_argument_order_preserve_side_effect_order() {
    let s = r#"import std.io struct T{a:Int b:Int c:Int}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn make(n:Int)->T{return T(c:mark(n+3),a:mark(n+1),b:mark(n+2))}
        fn combine(x:T,y:T,z:T)->T{return T(a:x.a,b:y.b,c:z.c)}
        fn main(){let t=combine(make(0),make(10),make(20)) io.println(t.a) io.println(t.b) io.println(t.c)}"#;
    let result = run(s);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        "3\n1\n2\n13\n11\n12\n23\n21\n22\n1\n12\n23\n"
    );
}
#[test]
fn max_valid_aggregate_frame_runs() {
    let mut source=String::from("import std.io struct Full{a:Int b:Int c:Int d:Int e:Int f:Int g:Int h:Int} fn make()->Full{return Full(a:1,b:2,c:3,d:4,e:5,f:6,g:7,h:8)} fn main(){");
    for i in 0..256 {
        source.push_str(&format!("let v{i}=make()\n"))
    }
    source.push_str("io.println(v0.a) io.println(v255.h)}");
    let result = run(&source);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(result.stdout, b"1\n8\n");
}

#[test]
fn tagged_enum_values_roundtrip_native_abi_and_match_copies() {
    let s = r#"import std.io
        type Id=distinct UInt64
        struct Customer{id:Id name:String}
        enum Lookup{ Missing Found(customer:Customer,cents:UInt64) Failed(reason:String) }
        struct Envelope{result:Lookup seq:UInt8}
        enum Packet{Empty Wrapped(env:Envelope)}
        fn find(n:Int)->Lookup{
            io.println(n)
            if n==0{return Lookup.Missing()}
            if n==1{return Lookup.Found(cents:18446744073709551615,customer:Customer(name:"Ada",id:Id(42)))}
            return Lookup.Failed(reason:"retry")
        }
        fn label(r:Lookup)->String{
            match r{
                Missing=>{return "missing"}
                Found(c,_)=>{return c.name}
                Failed(reason)=>{return reason}
            }
        }
        fn customer(r:Lookup)->Customer{
            match r{
                Found(c,_)=>{return c}
                Missing=>{return Customer(id:Id(0),name:"none")}
                Failed(_)=>{return Customer(id:Id(0),name:"error")}
            }
        }
        fn rec(n:Int)->Lookup{
            if n==0{return Lookup.Found(customer:Customer(id:Id(1),name:"base"),cents:0)}
            let previous=rec(n-1)
            match previous{
                Missing=>{return Lookup.Missing()}
                Found(c,amount)=>{return Lookup.Found(customer:c,cents:amount+1)}
                Failed(reason)=>{return Lookup.Failed(reason:reason)}
            }
        }
        fn main(){
            io.println(label(find(0)))
            io.println(label(find(1)))
            io.println(label(find(2)))
            io.println(unwrap(customer(find(1)).id))
            var r=find(1)
            let snapshot=r
            match r{
                Lookup.Missing()=>{io.println("unexpected")}
                Lookup.Found(c,amount)=>{r=Lookup.Missing() io.println(c.name) io.println(amount)}
                Lookup.Failed(_)=>{io.println("unexpected")}
            }
            io.println(label(r))
            io.println(label(snapshot))
            let packet=Packet.Wrapped(env:Envelope(seq:255,result:rec(6)))
            match packet{
                Empty=>{io.println("unexpected")}
                Wrapped(env)=>{
                    io.println(env.seq)
                    match env.result{
                        Lookup.Missing=>{io.println("unexpected")}
                        Lookup.Found(c,amount)=>{io.println(c.name) io.println(amount)}
                        Lookup.Failed(reason)=>{io.println(reason)}
                    }
                }
            }
        }
    "#;
    let result = run(s);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(String::from_utf8(result.stdout).unwrap(),"0\nmissing\n1\nAda\n2\nretry\n1\n42\n1\nAda\n18446744073709551615\nmissing\nAda\n255\nbase\n6\n");
}
#[test]
fn match_evaluates_once_and_payload_constructor_order() {
    let s = r#"import std.io enum E{A B C(a:Int,b:Int)}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn make()->E{io.println("once") return E.C(b:mark(2),a:mark(1))}
        fn main(){
            match make(){A=>{io.println("A")} B=>{io.println("B")} C(a,b)=>{io.println(a) io.println(b)}}
            io.println("after")
        }"#;
    let result = run(s);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(result.stdout, b"once\n2\n1\n1\n2\nafter\n");
}
#[test]
fn internal_corrupted_tag_traps_before_any_payload_access() {
    // Trusted test-only assembly mutation, never language source or public API.
    let src = r#"import std.io enum V{Small Large(n:Int)} fn main(){match V.Small(){Small=>{io.println("wrong")} Large(n)=>{io.println(n)}}}"#;
    let asm = assembly(src).unwrap().1;
    let needle = "  cmp QWORD PTR [rax], 0";
    assert_eq!(asm.matches(needle).count(), 1);
    let corrupted = asm.replace(
        needle,
        "  mov QWORD PTR [rax], 99\n  cmp QWORD PTR [rax], 0",
    );
    let result = run_asm(&corrupted);
    assert_eq!(result.status.signal(), Some(4));
    assert!(result.stdout.is_empty());
}
#[test]
fn inactive_enum_storage_is_initialized_even_over_dirty_stack() {
    // Trusted test-only harness pre-dirties the actual aggregate scratch
    // payload slots, then verifies constructor zeros before tag dispatch.
    let src = r#"import std.io enum V{Small Large(n:Int,s:String)} fn main(){match V.Small(){Small=>{io.println("ok")} Large(_,_)=>{}}}"#;
    let (ir, asm) = assembly(src).unwrap();
    let f = &ir.functions[ir.main];
    assert_eq!((f.locals, f.scratch), (0, 3));
    let first = "  mov QWORD PTR [rbp - 24], 0";
    assert!(asm.contains(first));
    let dirty=asm.replacen(first,"  mov QWORD PTR [rbp - 16], 77\n  mov QWORD PTR [rbp - 8], 88\n  mov QWORD PTR [rbp - 24], 0",1);
    let needle = "  cmp QWORD PTR [rax], 0";
    assert_eq!(dirty.matches(needle).count(), 1);
    let checked=dirty.replace(needle,"  cmp QWORD PTR [rax + 8], 0\n  jne .Larithmetic_fail\n  cmp QWORD PTR [rax + 16], 0\n  jne .Larithmetic_fail\n  cmp QWORD PTR [rax], 0");
    let result = run_asm(&checked);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(result.stdout, b"ok\n");
}
#[test]
fn sixty_four_variants_and_maximum_payload_are_native() {
    let mut source = "import std.io enum E{".to_owned();
    for n in 0..63 {
        source.push_str(&format!("V{n} "))
    }
    source.push_str("V63(a:Int,b:Int,c:Int,d:Int,e:Int,f:Int,g:Int)} fn main(){match E.V63(g:7,f:6,e:5,d:4,c:3,b:2,a:1){");
    for n in 0..63 {
        source.push_str(&format!("V{n}=>{{io.println(false)}} "))
    }
    source.push_str("V63(a,b,c,d,e,f,g)=>{io.println(a+b+c+d+e+f+g)}}}");
    let result = run(&source);
    assert!(result.status.success(), "{:?}", result.status);
    assert_eq!(result.stdout, b"28\n");
}

#[test]
fn closed_generic_values_copy_match_and_return_natively() {
    let source = r#"import std.io
        type CustomerId=distinct UInt64
        type InvoiceId=distinct UInt64
        struct Customer{id:CustomerId name:String}
        struct Envelope{result:Result<Optional<Customer>,InvoiceId> seq:UInt8}
        fn choose(n:Int)->Result<Optional<Customer>,InvoiceId>{
            if n==0{return Result<Optional<Customer>,InvoiceId>.Ok(value:Optional<Customer>.None())}
            if n==1{return Result<Optional<Customer>,InvoiceId>.Err(error:InvoiceId(18446744073709551615))}
            return Result<Optional<Customer>,InvoiceId>.Ok(value:Optional<Customer>.Some(value:Customer(name:"Ada",id:CustomerId(42))))
        }
        fn recurse(n:Int)->Envelope{if n==0{return Envelope(result:choose(2),seq:255)} return recurse(n-1)}
        fn show(x:Result<Optional<Customer>,InvoiceId>){
            match x{
                Ok(optional)=>{match optional{
                    None=>{io.println("missing")}
                    Some(customer)=>{io.println(unwrap(customer.id)) io.println(customer.name)}
                }}
                Err(error)=>{io.println(unwrap(error))}
            }
        }
        fn left(a:Optional<Int64>,b:Optional<Int>,c:Result<Bool,Int>)->Optional<Int>{match c{Ok(v)=>{if v{return a}else{return b}} Err(_)=>{return Optional<Int>.None()}}}
        fn mark()->Int{io.println("evaluate once") return 1}
        fn main(){
            var x=choose(0)
            let copy=x
            x=choose(1)
            show(copy)
            show(x)
            let envelope=recurse(6)
            io.println(envelope.seq)
            show(envelope.result)
            let answer=left(Optional<Int>.Some(value:7),Optional<Int64>.Some(value:8),Result<Bool,Int>.Ok(value:true))
            match answer{Optional<Int64>.Some(v)=>{io.println(v)} None=>{io.println(false)}}
            match choose(mark()){Err(id)=>{io.println(unwrap(id))} Ok(_)=>{io.println(false)}}
            io.println(1<2 && 2>=1)
        }"#;
    let out = run(source);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout,b"missing\n18446744073709551615\n255\n42\nAda\n7\nevaluate once\n18446744073709551615\ntrue\n");
}

#[test]
fn generic_optional_inactive_payload_and_bad_tag_are_hardened() {
    // Test-only assembly inspection of the same tagged representation used
    // by ordinary enums. Neither mutation can be expressed in safe source.
    let source = r#"import std.io fn main(){match Optional<Int>.None(){None=>{io.println("ok")} Some(v)=>{io.println(v)}}}"#;
    let (ir, asm) = assembly(source).unwrap();
    assert_eq!(ir.functions[ir.main].scratch, 2);
    let first = "  mov QWORD PTR [rbp - 16], 0";
    assert!(asm.contains(first));
    let dirty = asm.replacen(
        first,
        "  mov QWORD PTR [rbp - 8], 99\n  mov QWORD PTR [rbp - 16], 0",
        1,
    );
    let cmp = "  cmp QWORD PTR [rax], 0";
    assert_eq!(dirty.matches(cmp).count(), 1);
    let check = dirty.replace(
        cmp,
        "  cmp QWORD PTR [rax + 8], 0\n  jne .Larithmetic_fail\n  cmp QWORD PTR [rax], 0",
    );
    let out = run_asm(&check);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"ok\n");
    let corrupted = asm.replace(cmp, "  mov QWORD PTR [rax], 2\n  cmp QWORD PTR [rax], 0");
    let out = run_asm(&corrupted);
    assert_eq!(out.status.signal(), Some(4));
    assert!(out.stdout.is_empty());
}

#[test]
fn user_generic_functions_preserve_native_nominal_and_aggregate_abi() {
    let src = r#"import std.io
        type Id=distinct UInt64
        type Invoice=distinct UInt64
        struct Row{id:Id name:String}
        enum Value{Empty Present(row:Row)}
        fn id<T>(v:T)->T{return v}
        fn right<A,B>(a:A,b:B)->B{return id::<B>(b)}
        fn go<T>(n:Int,v:T)->T{if n==0{return v} return again::<T>(n-1,v)}
        fn again<T>(n:Int,v:T)->T{return go::<T>(n,v)}
        fn wrap<T,E>(v:T,err:E,good:Bool)->Result<Optional<T>,E>{
            if good{return Result<Optional<T>,E>.Ok(value:Optional<T>.Some(value:v))}
            return Result<Optional<T>,E>.Err(error:err)
        }
        fn show<T>(v:Optional<T>)->T{match v{Optional<T>.Some(value)=>{return value} None=>{return show::<T>(v)}}}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn main(){
            io.println(id::<Int>(mark(1)))
            io.println(id::<Int64>(2))
            io.println(id::<UInt64>(18446744073709551615))
            io.println(id::<Bool>(true))
            io.println(id::<String>("hello"))
            io.println(unwrap(id::<Id>(Id(42))))
            io.println(right::<Int,Int>(mark(3),mark(4)))
            var v=go::<Value>(5,Value.Present(row:Row(id:Id(99),name:"Ada")))
            let copy=v
            v=Value.Empty()
            match copy {Empty=>{io.println(false)} Present(row)=>{io.println(row.name) io.println(unwrap(row.id))}}
            let response=wrap::<Row,Invoice>(Row(id:Id(77),name:"Ivy"),Invoice(88),true)
            match response{Ok(o)=>{let row=show::<Row>(o) io.println(row.name) io.println(unwrap(row.id))} Err(_)=>{io.println(false)}}
            match wrap::<Row,Invoice>(Row(id:Id(77),name:"Ivy"),Invoice(88),false){Ok(_)=>{io.println(false)} Err(e)=>{io.println(unwrap(e))}}
            let n=id::<Int>(id::<Int64>(5))
            io.println(n<6 && n>=5)
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"1\n1\n2\n18446744073709551615\ntrue\nhello\n42\n3\n4\n4\nAda\n99\nIvy\n77\n88\ntrue\n"
    );
}
#[test]
fn concrete_specialization_retains_checked_arithmetic() {
    let src = "fn add<T>(a:T,b:T)->T{return a+b} fn main(){let n=add::<Int8>(127,1)}";
    let out = run(src);
    assert_eq!(out.status.code(), Some(70));
}

#[test]
fn user_generic_structs_and_enums_preserve_native_value_layout() {
    let src = r#"import std.io
        type CustomerId=distinct UInt64
        type InvoiceId=distinct UInt64
        struct Box<T>{value:T}
        struct Pair<A,B>{first:A second:B}
        enum Choice<T,E>{Empty Value(value:T) Error(error:E)}
        struct Envelope{data:Choice<Pair<Box<CustomerId>,Optional<String>>,InvoiceId> seq:UInt8}
        fn wrap<T>(v:T)->Box<T>{return Box::<T>(value:v)}
        fn choose<T,E>(v:T,e:E,mode:Int)->Choice<T,E>{
            if mode==0{return Choice::<T,E>.Empty()}
            if mode==1{return Choice::<T,E>.Error(error:e)}
            return Choice::<T,E>.Value(value:v)
        }
        fn cycle<T>(n:Int,v:T)->T{if n==0{return v} return cycle::<T>(n-1,v)}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn show(v:Choice<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>){
            match v{
                Empty=>{io.println("empty")}
                Value(pair)=>{io.println(unwrap(pair.first.value)) match pair.second{Some(s)=>{io.println(s)} None=>{io.println("none")}}}
                Choice<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>.Error(e)=>{io.println(unwrap(e))}
            }
        }
        fn main(){
            let numbers=Pair::<Int,Int>(second:mark(2),first:mark(1))
            io.println(numbers.first) io.println(numbers.second)
            let a:Box<Int>=Box::<Int64>(value:42)
            let b:Box<Box<Int64>>=Box::<Box<Int>>(value:a)
            io.println(b.value.value)
            let pair=Pair::<Box<CustomerId>,Optional<String>>(second:Optional<String>.Some(value:"Ada"),first:wrap::<CustomerId>(CustomerId(18446744073709551615)))
            var choice=choose::<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>(pair,InvoiceId(88),2)
            let snapshot=choice
            choice=choose::<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>(pair,InvoiceId(88),0)
            show(choice) show(snapshot)
            let envelope=cycle::<Envelope>(6,Envelope(data:choose::<Pair<Box<CustomerId>,Optional<String>>,InvoiceId>(pair,InvoiceId(88),1),seq:255))
            io.println(envelope.seq)
            show(envelope.data)
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"2\n1\n1\n2\n42\nempty\n18446744073709551615\nAda\n255\n88\n"
    );
}
#[test]
fn generic_enum_inactive_payload_is_zero_and_bad_tag_traps() {
    let src = r#"import std.io enum E<T>{Empty Large(v:T)} struct Pair<A,B>{first:A second:B}
        fn main(){match E::<Pair<Int,Int>>.Empty(){Empty=>{io.println("ok")} Large(_)=>{}}}"#;
    let (ir, asm) = assembly(src).unwrap();
    assert_eq!(ir.functions[ir.main].scratch, 3);
    let first = "  mov QWORD PTR [rbp - 24], 0";
    assert!(asm.contains(first));
    let dirty=asm.replacen(first,"  mov QWORD PTR [rbp - 16], 77\n  mov QWORD PTR [rbp - 8], 88\n  mov QWORD PTR [rbp - 24], 0",1);
    let cmp = "  cmp QWORD PTR [rax], 0";
    assert_eq!(dirty.matches(cmp).count(), 1);
    let checked=dirty.replace(cmp,"  cmp QWORD PTR [rax + 8], 0\n  jne .Larithmetic_fail\n  cmp QWORD PTR [rax + 16], 0\n  jne .Larithmetic_fail\n  cmp QWORD PTR [rax], 0");
    let out = run_asm(&checked);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"ok\n");
    let corrupt = asm.replace(cmp, "  mov QWORD PTR [rax], 99\n  cmp QWORD PTR [rax], 0");
    let out = run_asm(&corrupt);
    assert_eq!(out.status.signal(), Some(4));
    assert!(out.stdout.is_empty());
}

#[test]
fn call_scoped_borrows_read_write_and_copy_native_values() {
    let src = r#"import std.io
        type Id=distinct UInt64
        struct Row{id:Id name:String}
        enum State{Empty Found(row:Row)}
        fn read<T>(p:&T)->T{return *p}
        fn set<T>(p:&mut T,v:T){*p=v}
        fn bump(p:&mut Int)->Int{*p+=1 return *p}
        fn shared(a:&Int,b:&Int,c:Int)->Int{return *a+*b+c}
        fn change(p:&mut Row){let old=*p; *p=Row(id:Id(9),name:old.name)}
        fn state(p:&State)->String{match *p{Empty=>{return "empty"} Found(row)=>{return row.name}}}
        fn many(a:&mut Int,b:&mut Int,c:&Int,d:Int,e:Int,f:Int){*a=*c+d; *b=e+f}
        fn half(a:&mut Int,b:Int)->Int{*a=b/2 return *a}
        fn plus(a:Int,b:Int)->Int{return a+b}
        fn main(){
            var n=1
            io.println(bump(&mut n))
            io.println(shared(&n,&n,n))
            io.println(plus(bump(&mut n),read::<Int>(&n)))
            var m=0
            let k=3
            many(&mut n,&mut m,&k,4,5,6)
            io.println(n) io.println(m)
            io.println(half(&mut m,12))
            var row=Row(id:Id(42),name:"Ada")
            let before=read::<Row>(&row)
            change(&mut row)
            io.println(unwrap(before.id))
            io.println(unwrap(row.id))
            io.println(row.name)
            var s=State.Empty()
            set::<State>(&mut s,State.Found(row:row))
            io.println(state(&s))
            let snapshot=read::<State>(&s)
            set::<State>(&mut s,State.Empty())
            match snapshot{Empty=>{io.println(false)} Found(r)=>{io.println(unwrap(r.id))}}
            io.println(state(&s))
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"2\n6\n6\n7\n11\n6\n42\n9\nAda\nAda\n9\nempty\n"
    );
}
#[test]
fn aggregate_value_arguments_snapshot_before_later_mutation() {
    let src = r#"import std.io struct P{x:Int name:String}
        fn change(p:&mut P)->Int{*p=P(x:99,name:"new") return 1}
        fn show(p:P,n:Int){io.println(p.x) io.println(p.name) io.println(n)}
        fn main(){var p=P(x:42,name:"old") show(p,change(&mut p)) io.println(p.x) io.println(p.name)}"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"42\nold\n1\n99\nnew\n");
}
#[test]
fn reference_mutation_retains_checked_arithmetic() {
    let src = "fn bump(x:&mut UInt8){*x+=1} fn main(){var x:UInt8=255 bump(&mut x)}";
    assert_eq!(run(src).status.code(), Some(70));
}

#[test]
fn affine_ownership_moves_native_scalar_payloads_and_preserves_control_flow() {
    let src = r#"import std.io
        type Id=distinct UInt64
        enum Choice{A B}
        fn pass<T>(a:Owned<T>)->Owned<T>{return a}
        fn choose(flag:Bool,a:Owned<Int>)->Int{if flag{return take(a)} return take(a)+1}
        fn select(c:Choice,a:Owned<Int>)->Int{match c{A=>{return take(a)} B=>{}} return take(a)+2}
        fn main(){
            let a=own(Id(18446744073709551615))
            let b=pass::<Id>(a)
            io.println(unwrap(take(b)))
            var x=own(1)
            let old=take(x)
            io.println(old)
            if true{x=own(2)}else{x=own(3)}
            x=x
            var i=0
            while i<3{let n=take(x) x=own(n+1) i+=1}
            io.println(take(x))
            io.println(choose(true,own(10)))
            io.println(choose(false,own(10)))
            io.println(select(Choice.B(),own(20)))
            let flag=own(true)
            io.println(false && take(flag))
            let s=own("Ada")
            io.println(take(pass::<String>(s)))
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"18446744073709551615\n1\n5\n10\n11\n22\nfalse\nAda\n"
    );
}
#[test]
fn native_move_clears_the_source_slot() {
    let src = "import std.io fn main(){let a=own(42) let b=a io.println(take(b))}";
    let (_, asm) = assembly(src).unwrap();
    let needle = "  mov QWORD PTR [rbp - 8], 0";
    assert!(asm.contains(needle), "{asm}");
    // Trusted harness: assert the source slot has actually been cleared
    // before consuming b. No source-level inspection of moved slot exists.
    let asm = asm.replacen(
        needle,
        &format!("{needle}\n  cmp QWORD PTR [rbp - 8], 0\n  jne .Larithmetic_fail"),
        1,
    );
    let out = run_asm(&asm);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"42\n");
}

#[test]
fn arena_scope_cleanup_reassignment_returns_and_temporary_transfers() {
    let src = r#"import std.io
        type Id=distinct UInt64
        struct P{x:Int}
        enum Choice{A B}
        fn pass<T>(a:ArenaBox<T>)->ArenaBox<T>{
            let extra=allocate(0)
            return a
        }
        fn recurse(n:Int,a:ArenaBox<Int>)->ArenaBox<Int>{
            let extra=allocate(n)
            if n==0{return a}
            return recurse(n-1,a)
        }
        fn consume(a:ArenaBox<Int>){let extra=allocate(1)}
        fn early(flag:Bool)->Int{
            let a=allocate(7)
            if flag{return extract(a)}
            return 2
        }
        fn aggregate()->P{let a=allocate(42) return P(x:10)}
        fn main(){
            let a=pass::<Id>(allocate(Id(18446744073709551615)))
            io.println(unwrap(extract(a)))
            let b=recurse(10,allocate(55))
            io.println(extract(b))
            var i=0
            var value=allocate(0)
            while i<4000{
                let local=allocate(i)
                if i%2==0{let n=extract(local)}else{let other=allocate(i)}
                match Choice.B(){A=>{let x=allocate(1)} B=>{let y=allocate(2)}}
                consume(allocate(i))
                let n=early(i%2==0)
                let p=aggregate()
                value=allocate(n+p.x)
                value=value
                i+=1
            }
            io.println(extract(value))
            io.println(extract(allocate("Ada")))
            drop(allocate(99))
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"18446744073709551615\n55\n12\nAda\n");
}

#[test]
fn arena_capacity_exact_exhaustion_and_live_reassignment_policy() {
    let mut src = "import std.io fn main(){".to_owned();
    for i in 0..128 {
        src.push_str(&format!("var x{i}=allocate({i}) "));
    }
    let mut ok = src.clone();
    ok.push_str("drop(x0) let x128=allocate(128) io.println(extract(x128))}");
    let out = run(&ok);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"128\n");
    let mut exhausted = src.clone();
    exhausted.push_str("let x128=allocate(128)}");
    assert_eq!(run(&exhausted).status.code(), Some(72));
    let mut replacement = src;
    replacement.push_str("x0=allocate(999)}");
    assert_eq!(run(&replacement).status.code(), Some(72));
}

#[test]
fn private_arena_integrity_and_payload_clear_are_native() {
    let src = "import std.io fn main(){io.println(extract(allocate(42)))}";
    let (_, asm) = assembly(src).unwrap();
    assert!(asm.contains(".Larena_data:"));
    assert!(!assembly("fn main(){}").unwrap().1.contains(".Larena_data:"));
    // Trusted test-only machine-code mutations; no source handle access.
    let call = "  call .Larena_extract";
    assert_eq!(asm.matches(call).count(), 1);
    for invalid in ["0", "129", "-1"] {
        let changed = asm.replacen(call, &format!("  mov rdi, {invalid}\n{call}"), 1);
        assert_eq!(run_asm(&changed).status.code(), Some(71));
    }
    let duplicate = asm.replacen(
        call,
        "  push rdi\n  call .Larena_extract\n  pop rdi\n  call .Larena_extract",
        1,
    );
    assert_eq!(run_asm(&duplicate).status.code(), Some(71));
    let clear=asm.replacen(call,"  call .Larena_extract\n  lea rdx, [rip + .Larena_data]\n  cmp QWORD PTR [rdx], 0\n  jne .Larithmetic_fail\n  lea rdx, [rip + .Larena_occupied]\n  cmp BYTE PTR [rdx], 0\n  jne .Larithmetic_fail",1);
    let out = run_asm(&clear);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"42\n");
}

#[test]
fn native_typed_exceptions_propagate_and_restore_partial_expression_stack() {
    let src = r#"import std.io
        type First=distinct Int
        type Second=distinct String
        type Flag=distinct Bool
        struct P{x:Int}
        fn mark(n:Int)->Int{io.println(n) return n}
        fn fail(n:Int)->Int throws First{io.println(n) throw First(n+10)}
        fn sink(a:Int,b:Int,c:Int)->Int{io.println("sink") return a+b+c}
        fn cascade(n:Int)->Int throws First{
            if n==0{return fail(5)}
            return 100 + cascade(n-1)
        }
        fn choose(flag:Bool)->Int throws First,Second{
            if flag{throw Second("second")}
            return 42
        }
        fn unit(flag:Bool) throws Flag{if flag{throw Flag(true)}}
        fn generic<T>(e:T) throws T{throw e}
        fn nested()->First throws Second{throw Second("payload")}
        fn wrap() throws First,Second{throw nested()}
        fn aggregate()->P{try{return P(x:fail(7))}catch First as e{return P(x:unwrap(e))}}
        fn main(){
            try{let x=sink(mark(1),10+fail(2),mark(3)) io.println(x)}
            catch First as e{io.println(unwrap(e))}
            io.println(sink(1,2,3))
            try{let x=cascade(4)}catch First as e{io.println(unwrap(e))}
            try{let x=choose(false) io.println(x)}catch First{}catch Second{}
            try{try{let x=choose(true)}catch Second as e{io.println(unwrap(e)) throw e}}catch First{}catch Second as e{io.println(unwrap(e))}
            try{unit(false) io.println("unit ok") unit(true)}catch Flag as e{io.println(unwrap(e))}
            try{generic::<First>(First(99))}catch First as e{io.println(unwrap(e))}
            try{wrap()}catch First{io.println("wrong")}catch Second as e{io.println(unwrap(e))}
            let p=aggregate()
            io.println(p.x)
            try{let x=false && fail(99)>0 io.println(x)}catch First{io.println("wrong")}
            io.println("done")
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout,b"1\n2\n12\nsink\n6\n5\n15\n42\nsecond\nsecond\nunit ok\ntrue\n99\npayload\n7\n17\nfalse\ndone\n");
}
#[test]
fn fatal_traps_are_not_caught_as_recoverable_errors() {
    let src="import std.io type E=distinct Int fn maybe() throws E{} fn main(){try{let n=1/0 maybe()}catch E{io.println(\"wrong\")}}";
    let out = run(src);
    assert_eq!(out.status.code(), Some(70));
    assert!(out.stdout.is_empty());
}
#[test]
fn exceptional_epilogue_rejects_invalid_native_tag() {
    let src="import std.io type E=distinct Int fn fail() throws E{throw E(42)} fn main(){try{fail()}catch E as e{io.println(unwrap(e))}}";
    let (_, asm) = assembly(src).unwrap();
    assert_eq!(asm.matches("  mov rdx, 1").count(), 1);
    let corrupted = asm.replacen("  mov rdx, 1", "  mov rdx, 99", 1);
    let out = run_asm(&corrupted);
    assert_eq!(out.status.signal(), Some(4));
    assert!(out.stdout.is_empty());
    assert_eq!(run(src).stdout, b"42\n");
}

#[test]
fn native_finalizers_resume_exact_pending_completion_and_nested_order() {
    let src = r#"import std.io
        type E=distinct Int
        type F=distinct String
        struct P{x:Int name:String}
        fn fail(n:Int)->Int throws E{io.println(n) throw E(n)}
        fn failf() -> Int throws F{throw F("F")}
        fn ret()->Int{
            var n=42
            try{
                try{return n}finally{io.println("inner return") n=99}
            }finally{
                try{throw E(77)}catch E as e{io.println(unwrap(e))}
                finally{io.println("nested finalizer")}
                io.println("outer return")
            }
        }
        fn fromcatch()->Int{
            try{throw E(1)}catch E as e{return unwrap(e)+10}
            finally{io.println("catch return")}
        }
        fn aggregate()->P{
            try{return P(x:12,name:"saved")}
            finally{let temp=P(x:99,name:"new") io.println(temp.name)}
        }
        fn propagate() throws E{
            try{throw E(55)}
            finally{
                try{throw E(88)}catch E as e{io.println(unwrap(e))}
                finally{io.println("inner cleanup")}
                io.println("propagate cleanup")
            }
        }
        fn rethrow() throws E{
            try{throw E(66)}catch E as e{throw e}
            finally{io.println("rethrow cleanup")}
        }
        fn catchreturn()->Int throws F{
            try{throw E(4)}catch E{return failf()}
            finally{io.println("catch return error")}
        }
        fn returnerror()->Int throws E{
            try{return 10+fail(9)}
            finally{io.println("return error cleanup")}
        }
        fn nested_error() throws E{
            try{try{throw E(100)}finally{io.println("inner error")}}
            finally{io.println("outer error")}
        }
        fn main(){
            try{io.println("normal")}finally{io.println("normal cleanup")}
            try{throw E(2)}catch E as e{io.println(unwrap(e))}finally{io.println("handled cleanup")}
            io.println(ret())
            io.println(fromcatch())
            let p=aggregate()
            io.println(p.x) io.println(p.name)
            try{propagate()}catch E as e{io.println(unwrap(e))}
            try{rethrow()}catch E as e{io.println(unwrap(e))}
            try{let x=catchreturn()}catch F as e{io.println(unwrap(e))}
            try{let x=returnerror()}catch E as e{io.println(unwrap(e))}
            try{nested_error()}catch E as e{io.println(unwrap(e))}
            var i=0
            while i<3{try{if i%2==0{throw E(i)}}catch E{}finally{i+=1}}
            io.println(i)
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout,b"normal\nnormal cleanup\n2\nhandled cleanup\ninner return\n77\nnested finalizer\nouter return\n42\ncatch return\n11\nnew\n12\nsaved\n88\ninner cleanup\npropagate cleanup\n55\nrethrow cleanup\n66\ncatch return error\nF\n9\nreturn error cleanup\n9\ninner error\nouter error\n100\n3\n");
}
#[test]
fn fatal_traps_bypass_pending_finalizers() {
    for src in [
        "import std.io fn main(){try{let n=1/0}finally{io.println(\"wrong\")}}",
        "import std.io fn f()->Int{try{return 5}finally{let n=1/0}} fn main(){io.println(f())}",
        "import std.io type E=distinct Int fn main(){try{throw E(1)}catch E{let n=1/0}finally{io.println(\"wrong\")}}",
    ]{
        let out=run(src);
        assert_eq!(out.status.code(),Some(70));
        assert!(out.stdout.is_empty());
    }
}
#[test]
fn finally_restores_nested_pending_status_across_caught_error_in_finalizer() {
    let src = r#"import std.io type E=distinct String
       fn f()->String throws E{
           try{throw E("original")}finally{
              try{throw E("local")}catch E as e{io.println(unwrap(e))}finally{io.println("cleanup")}
           }
       }
       fn main(){try{let s=f()}catch E as e{io.println(unwrap(e))}}"#;
    let out = run(src);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"local\ncleanup\noriginal\n");
}

#[test]
fn invalid_pending_finalizer_kind_traps() {
    let src = "import std.io fn main(){try{}finally{} io.println(\"done\")}";
    let (_, asm) = assembly(src).unwrap();
    let needle = "  cmp QWORD PTR [rbp - 8], 0";
    assert_eq!(asm.matches(needle).count(), 1);
    let corrupt = asm.replacen(
        needle,
        "  mov QWORD PTR [rbp - 8], 99\n  cmp QWORD PTR [rbp - 8], 0",
        1,
    );
    let out = run_asm(&corrupt);
    assert_eq!(out.status.signal(), Some(4));
    assert!(out.stdout.is_empty());
    assert_eq!(run(src).stdout, b"done\n");
}

#[test]
fn exceptional_cleanup_reuses_arena_through_nested_handlers_and_finalizers() {
    let src = r#"import std.io
        type E=distinct Int
        type F=distinct String
        struct P{x:Int}
        fn fail(n:Int)->Int throws E{let local=allocate(n) throw E(n)}
        fn failf()->Int throws F{let local=allocate(2) throw F("text")}
        fn ordinary()->Int{let local=allocate(11) return 11}
        fn success()->Int throws E{let local=allocate(12) return 12}
        fn unit() throws E{let local=allocate(13)}
        fn success_final()->Int throws E{
            let outer=allocate(14)
            try{let local=allocate(15) return 14}
            finally{let other=allocate(16)}
        }
        fn returned()->P{
            let outer=allocate(17)
            try{let local=allocate(18) return P(x:17)}
            finally{let other=allocate(19)}
        }
        fn propagate(n:Int) throws E{
            let outside=allocate(n)
            try{
                let a=allocate(n)
                let x=20+fail(n)
            }finally{
                let local=allocate(n)
                try{let inner=allocate(n) let x=fail(n+1)}catch E as e{let keep=allocate(unwrap(e))}
            }
        }
        fn rethrow(n:Int) throws E{
            try{let a=allocate(n) throw E(n)}
            catch E as e{let b=allocate(n) throw e}
            finally{let c=allocate(n)}
        }
        fn recurse(n:Int) throws E{
            let a=allocate(n)
            if n==0{throw E(33)}
            recurse(n-1)
        }
        fn main(){
            let retained=allocate(99)
            var i=0
            var sum=0
            while i<3000{
                try{let a=allocate(i) let b=allocate(i) if i%2==0{drop(a)} let n=fail(i)}
                catch E as e{let c=allocate(unwrap(e)) sum+=unwrap(e)}
                finally{let d=allocate(i)}
                try{propagate(i)}catch E as e{let c=allocate(unwrap(e))}
                try{rethrow(i)}catch E{}
                try{recurse(3)}catch E as e{let c=allocate(unwrap(e))}
                try{let n=success() unit() let m=success_final() sum+=n+m}
                catch E{io.println("wrong")}
                let p=returned()
                let n=ordinary()
                i+=1
            }
            io.println(i)
            io.println(sum)
            io.println(extract(retained))
            try{let a=allocate(42) let n=11+failf()}catch F as e{io.println(unwrap(e))}
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"3000\n4576500\n99\ntext\n");
}

#[test]
fn abandoned_lexical_resource_region_releases_capacity_before_handler_and_finalizer() {
    let prefix="import std.io type E=distinct Int fn f()->Int throws E{throw E(9)} fn main(){let retained=allocate(777) ";
    let mut src = prefix.to_owned();
    src.push_str("try{");
    for i in 0..127 {
        src.push_str(&format!("let a{i}=allocate({i}) "));
    }
    src.push_str("let n=2+f()}catch E as e{");
    for i in 0..127 {
        src.push_str(&format!("let b{i}=allocate({i}) "));
    }
    src.push_str("io.println(unwrap(e))}finally{");
    for i in 0..127 {
        src.push_str(&format!("let c{i}=allocate({i}) "));
    }
    src.push_str("io.println(\"finally\")} io.println(extract(retained))}");
    let out = run(&src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"9\nfinally\n777\n");
    // Live enclosing owner must remain allocated while inner scope handler
    // runs; exhausting 128 additional cells establishes no early release.
    let mut src = prefix.to_owned();
    src.push_str("try{let a=allocate(1) let n=f()}catch E{");
    for i in 0..128 {
        src.push_str(&format!("let b{i}=allocate({i}) "));
    }
    src.push_str("}io.println(extract(retained))}");
    assert_eq!(run(&src).status.code(), Some(72));
}

#[test]
fn early_return_releases_full_protected_region_before_finalizer() {
    let mut src = "import std.io fn f()->Int{try{".to_owned();
    for i in 0..128 {
        src.push_str(&format!("let a{i}=allocate({i}) "));
    }
    src.push_str("return 42}finally{");
    for i in 0..128 {
        src.push_str(&format!("let b{i}=allocate({i}) "));
    }
    src.push_str("io.println(\"cleanup\")}} fn main(){io.println(f())}");
    let out = run(&src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"cleanup\n42\n");
}

#[test]
fn exceptional_cleanup_discards_partial_call_operands_and_preserves_error_payload() {
    let src = r#"import std.io type E=distinct String
        fn mark(n:Int)->Int{io.println(n) return n}
        fn fault()->Int throws E{let a=allocate(1) throw E("payload")}
        fn sink(a:Int,b:Int,c:Int)->Int{io.println("wrong") return a+b+c}
        fn main(){
            try{let live=allocate(2) let n=sink(mark(10),100+fault(),mark(20))}
            catch E as e{io.println(unwrap(e))}
            finally{let live=allocate(3) io.println("cleanup")}
            io.println(mark(30))
        }"#;
    let out = run(src);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"10\npayload\ncleanup\n30\n30\n");
}

#[test]
fn manifest_authority_controls_actual_native_seccomp() {
    use xeo_compiler::{assembly_with_manifest, manifest::Manifest};
    for (approved, import) in [(false, false), (true, false), (true, true)] {
        let m = Manifest::parse(&format!(
            "[security]\ndefault=\"deny\"\n[console]\nstdout={approved}"
        ))
        .unwrap();
        let src = if import {
            "import std.io fn main(){io.println(\"approved\")}"
        } else {
            "fn main(){}"
        };
        let (ir, asm) = assembly_with_manifest(src, Some(&m)).unwrap();
        assert_eq!(ir.stdout, approved && import);
        let out = run_asm(&asm);
        assert!(out.status.success());
        assert_eq!(
            out.stdout,
            if import {
                b"approved\n".as_slice()
            } else {
                b"".as_slice()
            }
        );
        let needle = "  call .Lfn0";
        for nr in [41, 257, 39, 0x40000001] {
            let modified = asm.replacen(
                needle,
                &format!(
                    "  mov eax, {nr}\n  xor edi, edi\n  xor esi, esi\n  xor edx, edx\n  syscall"
                ),
                1,
            );
            assert_eq!(run_asm(&modified).status.signal(), Some(31));
        }
        for fd in [1u64, 2, 4294967297] {
            let modified = asm.replacen(
                needle,
                &format!(
                    "  mov eax, 1\n  mov rdi, {fd}\n  xor esi, esi\n  xor edx, edx\n  syscall"
                ),
                1,
            );
            let result = run_asm(&modified);
            if fd == 1 && import {
                assert!(result.status.success())
            } else {
                assert_eq!(result.status.signal(), Some(31));
            }
        }
    }
}

fn free_loopback_port() -> u16 {
    let s = reserve_test_port();
    let port = s.local_addr().unwrap().port();
    // Keep the reservation open across the assembler/linker subprocesses.
    // Release immediately before spawning the actual native program.
    RESERVED_PORT.with(|slot| {
        assert!(
            slot.borrow().is_none(),
            "previous test reservation was not released"
        );
        *slot.borrow_mut() = Some(s);
    });
    port
}
fn listener_asm(port: u16) -> String {
    let m = xeo_compiler::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"
    ))
    .unwrap();
    xeo_compiler::assembly_with_manifest(
        &format!("import std.net fn main(){{net.serve({port},\"hello\")}}"),
        Some(&m),
    )
    .unwrap()
    .1
}
// Test-only startup diagnostics: each failure branch gets a distinct exit
// code, so a probe that never reached the seccomp boundary cannot be confused
// with a filter failure. Production assembly and the actual startup tests
// are unchanged.
fn diagnostic_listener_startup(text: &str) -> String {
    let marker = "  # No application code or arbitrary syscall execution beyond this point.";
    let (pre, post) = text
        .split_once(marker)
        .expect("missing native sandbox boundary");
    let mut n = 0;
    let mut instrumented = String::new();
    let mut labels = String::new();
    for line in pre.lines() {
        if line.ends_with(" .Lstartup_fail") {
            n += 1;
            let label = format!(".Ltest_startup_{n}");
            instrumented.push_str(&line.replace(".Lstartup_fail", &label));
            labels.push_str(&format!("{label}:\n  mov edi, {}\n  jmp .Lexit\n", 100 + n));
        } else {
            instrumented.push_str(line);
        }
        instrumented.push('\n');
    }
    assert_eq!(n, 11, "unexpected native startup branch count");
    instrumented.push_str(marker);
    instrumented.push_str(post);
    let old = ".Lstartup_fail:\n";
    instrumented = instrumented.replacen(old, &format!("{labels}{old}"), 1);
    instrumented
}
fn instrument_listener_startup(text: &str) -> String {
    atomic_listener_port(&diagnostic_listener_startup(text))
}
// For isolated startup/timeout/filter fixtures only, use a kernel-allocated
// loopback port. Exact manifest-approved port binding is exercised by actual
// client tests and the unmodified occupied-port startup test.
fn atomic_listener_port(text: &str) -> String {
    let address = text
        .lines()
        .find(|line| line.starts_with("  .byte ") && line.ends_with(", 127, 0, 0, 1"))
        .expect("missing listener sockaddr");
    assert_eq!(text.matches(address).count(), 1);
    text.replacen(address, "  .byte 0, 0, 127, 0, 0, 1", 1)
}
fn run_probe_asm(text: &str) -> Output {
    let instrumented = instrument_listener_startup(text);
    let result = run_asm(&instrumented);
    assert!(!matches!(result.status.code(),Some(101..=111)),"native probe startup failed at stage {:?} (1=no_new_privs,2..3=personality,4..6=stdio,7=close_range,8=socket,9=bind,10=listen,11=seccomp)",result.status.code());
    result
}
fn listener_probe(instructions: &str) -> Output {
    let asm = listener_asm(free_loopback_port());
    let marker = "  # No application code or arbitrary syscall execution beyond this point.";
    assert_eq!(asm.matches(marker).count(), 1);
    run_probe_asm(&asm.replacen(
        marker,
        &format!("{marker}\n{instructions}\n  xor edi, edi\n  jmp .Lexit"),
        1,
    ))
}
#[test]
fn listener_seccomp_rejects_unapproved_syscalls_and_high_bits() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    for nr in [0, 1, 3, 39, 41, 42, 43, 49, 50, 54, 257, 0x4000002c] {
        let out = listener_probe(&format!(
            "  mov eax, {nr}\n  xor edi, edi\n  xor esi, esi\n  xor edx, edx\n  syscall"
        ));
        assert_eq!(out.status.signal(), Some(31), "nr={nr}: {:?}", out.status);
    }
    let poll = "  mov eax, 7\n  lea rdi, [rip + .Lpollfd]\n  mov esi, 1\n  mov edx, 5000";
    for bad in [
        "xor edi, edi",
        "mov rax, 4294967296\n  add rdi, rax\n  mov eax, 7",
        "mov esi, 2",
        "mov rsi, 4294967297",
        "mov edx, 4999",
        "mov rdx, 4294972296",
    ] {
        let out = listener_probe(&format!("{poll}\n  {bad}\n  syscall"));
        assert_eq!(
            out.status.signal(),
            Some(31),
            "poll {bad}: {:?}",
            out.status
        );
    }
    let accept =
        "  mov eax, 288\n  mov edi, 3\n  xor esi, esi\n  xor edx, edx\n  mov r10d, 0x80800";
    for bad in [
        "mov edi, 4",
        "mov rdi, 4294967299",
        "mov esi, 1",
        "mov rsi, 4294967296",
        "mov edx, 1",
        "mov rdx, 4294967296",
        "mov r10d, 0",
        "mov r10, 4295493632",
    ] {
        let out = listener_probe(&format!("{accept}\n  {bad}\n  syscall"));
        assert_eq!(
            out.status.signal(),
            Some(31),
            "accept {bad}: {:?}",
            out.status
        );
    }
    let send="  mov eax, 44\n  mov edi, 4\n  lea rsi, [rip + .Lpayload]\n  mov edx, 5\n  mov r10d, 0x4000\n  xor r8d, r8d\n  xor r9d, r9d";
    for bad in [
        "mov edi, 3",
        "mov rdi, 4294967300",
        "xor esi, esi",
        "mov rax, 4294967296\n  add rsi, rax\n  mov eax, 44",
        "mov edx, 4",
        "mov rdx, 4294967301",
        "xor r10d, r10d",
        "mov r10, 4294983680",
        "mov r8d, 1",
        "mov r8, 4294967296",
        "mov r9d, 1",
        "mov r9, 4294967296",
    ] {
        let out = listener_probe(&format!("{send}\n  {bad}\n  syscall"));
        assert_eq!(
            out.status.signal(),
            Some(31),
            "send {bad}: {:?}",
            out.status
        );
    }
}
#[test]
fn listener_startup_conflict_and_timeout_fail_closed() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let occupied = reserve_test_port();
    let asm = listener_asm(occupied.local_addr().unwrap().port());
    assert_eq!(run_asm(&asm).status.code(), Some(125));
    // The idle and invalid-seccomp fixtures do not need a client or any
    // particular port. Atomically allocate in their test-only sockaddr.
    let asm = listener_asm(12345);
    assert_eq!(run_probe_asm(&asm).status.code(), Some(75));
    let invalid = asm.replacen(
        "  mov esi, 2\n  lea rdx, [rip + .Lseccomp_program]",
        "  mov esi, 99\n  lea rdx, [rip + .Lseccomp_program]",
        1,
    );
    assert_ne!(invalid, asm);
    // Force the exact personality query's negative and unsafe-bit results.
    // The diagnostic labels distinguish both newly guarded reasons from a
    // failure in the actual no_new_privs/socket/filter installation.
    let personality = "  mov eax, 135\n  mov edi, -1\n  syscall\n";
    assert_eq!(asm.matches(personality).count(), 1);
    for (word, stage) in [("  mov rax, -1\n", 102), ("  mov eax, 0x0400000\n", 103)] {
        let forced = asm.replacen(personality, &format!("{personality}{word}"), 1);
        assert_eq!(
            run_asm(&instrument_listener_startup(&forced)).status.code(),
            Some(stage)
        );
        assert_eq!(
            run_asm(&atomic_listener_port(&forced)).status.code(),
            Some(125)
        );
    }
    // Distinguish the eleventh startup branch (seccomp installation) from
    // earlier socket/bind failures, then retain the real fatal125 check.
    assert_eq!(
        run_asm(&instrument_listener_startup(&invalid))
            .status
            .code(),
        Some(111)
    );
    assert_eq!(
        run_asm(&atomic_listener_port(&invalid)).status.code(),
        Some(125)
    );
}

fn http_asm(port: u16, body: &str) -> String {
    let m = xeo_compiler::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"
    ))
    .unwrap();
    xeo_compiler::assembly_with_manifest(
        &format!("import std.web fn main(){{web.serve({port},\"{body}\")}}"),
        Some(&m),
    )
    .unwrap()
    .1
}
fn http_exchange(
    port: u16,
    asm: &str,
    segments: &[&[u8]],
    eof: bool,
) -> (std::process::ExitStatus, Vec<u8>) {
    use std::{
        io::{Read, Write},
        net::{Shutdown, TcpStream},
        thread,
        time::{Duration, Instant},
    };
    let (_d, exe) = link_asm(&diagnostic_listener_startup(asm));
    let mut child = {
        let _spawn_guard = PROCESS_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        release_reserved_port();
        Command::new(exe).spawn().unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut peer = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("server exited before connect to {port}: {status:?}");
        }
        assert!(Instant::now() < deadline, "connect timeout");
        thread::sleep(Duration::from_millis(5));
    };
    peer.set_read_timeout(Some(Duration::from_secs(12)))
        .unwrap();
    for chunk in segments {
        if peer.write_all(chunk).is_err() {
            break;
        }
        if segments.len() > 1 {
            thread::sleep(Duration::from_millis(20));
        }
    }
    if eof {
        let _ = peer.shutdown(Shutdown::Write);
    }
    let mut received = Vec::new();
    if let Err(e) = peer.read_to_end(&mut received) {
        assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ),
            "{e}"
        );
    }
    (child.wait().unwrap(), received)
}
fn good_http(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()
}
#[test]
fn native_http_valid_fragmentation_and_bounds() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let port = free_loopback_port();
    let asm = http_asm(port, "café 🌊");
    let host = format!("hOsT: 127.0.0.1:{port}\r");
    let parts = [
        b"GET / HTTP/1.1\r".as_slice(),
        b"\n".as_slice(),
        host.as_bytes(),
        b"\nUser-Agent: test\r\nAccept: */*\r\nCONNECTION: Close\r\n\r".as_slice(),
        b"\n".as_slice(),
    ];
    let (s, r) = http_exchange(port, &asm, &parts, false);
    assert!(s.success(), "{s:?}");
    assert_eq!(r, good_http("café 🌊"));
    for host in ["localhost", "127.0.0.1"] {
        let port = free_loopback_port();
        let asm = http_asm(port, "x");
        let q = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (s, r) = http_exchange(port, &asm, &[q.as_bytes()], false);
        assert!(s.success(), "{s:?}");
        assert_eq!(r, good_http("x"));
    }
    let port = free_loopback_port();
    let body = "é".repeat(512);
    let asm = http_asm(port, &body);
    let prefix = "GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ";
    let suffix = "\r\n\r\n";
    let q = format!(
        "{prefix}{}{suffix}",
        "a".repeat(4096 - prefix.len() - suffix.len())
    );
    assert_eq!(q.len(), 4096);
    let (s, r) = http_exchange(port, &asm, &[q.as_bytes()], false);
    assert!(s.success(), "{s:?}");
    assert_eq!(r, good_http(&body));
}
#[test]
fn native_http_rejects_malformed_and_ambiguous_requests() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let requests: &[&[u8]]=&[
        b"GET / HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\nHost: evil\r\n\r\n", b"GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nhOsT: localhost\r\n\r\n",b"GET / HTTP/1.1\r\nHost : localhost\r\n\r\n",b"GET / HTTP/1.1\r\n Host: localhost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\ntRaNsFeR-EnCoDiNg: chunked\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\nX", b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET / HTTP/1.1\nHost: localhost\n\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: \x00bad\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: a\tbad\r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET /../ HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET /%2e HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET /?a HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n",b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\naccept: text/plain\r\n\r\n", b"GET / HTTP/1.1\r\nHost: localhost \r\n\r\n",b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: \r\n\r\n",
    ];
    for q in requests {
        let p = free_loopback_port();
        let asm = http_asm(p, "x");
        let (s, r) = http_exchange(p, &asm, &[q], true);
        assert!(!s.success() && r.is_empty(), "{q:?}: {s:?} {r:?}");
    }
    let p = free_loopback_port();
    let asm = http_asm(p, "x");
    let q = format!(
        "GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {}\r\n\r\n",
        "a".repeat(4096)
    );
    let (s, r) = http_exchange(p, &asm, &[q.as_bytes()], true);
    assert_eq!(s.code(), Some(76));
    assert!(r.is_empty());
    let p = free_loopback_port();
    let asm = http_asm(p, "x");
    let (s, r) = http_exchange(p, &asm, &[b"GET /"], false);
    assert_eq!(s.code(), Some(75));
    assert!(r.is_empty());
}
#[test]
fn native_http_partial_send_advances_and_caps_attempts() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    // Instrument only the trusted send syscall length, forcing real partial
    // sends while preserving the production progress logic and BPF policy.
    let p = free_loopback_port();
    let asm = http_asm(p, "hello");
    let marker = "  mov r10d, 0x4000";
    let short = asm.replacen(
        marker,
        "  cmp rdx, 16\n  jbe 1f\n  mov edx, 16\n1:\n  mov r10d, 0x4000",
        1,
    );
    assert_ne!(short, asm);
    let (s, r) = http_exchange(
        p,
        &short,
        &[b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"],
        false,
    );
    assert!(s.success(), "{s:?}");
    assert_eq!(r, good_http("hello"));
    let p = free_loopback_port();
    let asm = http_asm(p, "hello");
    let short = asm.replacen(marker, "  mov edx, 1\n  mov r10d, 0x4000", 1);
    let (s, r) = http_exchange(
        p,
        &short,
        &[b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"],
        false,
    );
    assert_eq!(s.code(), Some(74));
    assert_eq!(r, good_http("hello")[..16]);
}
#[test]
fn native_http_seccomp_rejects_recv_and_send_argument_bypasses() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let marker = "  # No application code or arbitrary syscall execution beyond this point.";
    let recv="  mov eax, 45\n  mov edi, 4\n  lea rsi, [rip + .Lrecv_chunk]\n  mov edx, 512\n  xor r10d, r10d\n  xor r8d, r8d\n  xor r9d, r9d";
    let send="  mov eax, 44\n  mov edi, 4\n  lea rsi, [rip + .Lsend_chunk]\n  mov edx, 5\n  mov r10d, 0x4000\n  xor r8d, r8d\n  xor r9d, r9d";
    for (base, changes) in [
        (
            recv,
            vec![
                "mov edi, 3",
                "mov rdi,4294967300",
                "inc rsi",
                "mov rax,4294967296\n  add rsi,rax\n  mov eax,45",
                "mov edx,513",
                "mov rdx,4294967808",
                "mov r10d,1",
                "mov r10,4294967296",
                "mov r8d,1",
                "mov r9d,1",
            ],
        ),
        (
            send,
            vec![
                "mov edi,3",
                "mov rdi,4294967300",
                "inc rsi",
                "mov rax,4294967296\n  add rsi,rax\n  mov eax,44",
                "xor edx,edx",
                "mov edx,2049",
                "mov rdx,4294967301",
                "xor r10d,r10d",
                "mov r10,4294983680",
                "mov r8d,1",
                "mov r9d,1",
            ],
        ),
    ] {
        for bad in changes {
            let asm = http_asm(free_loopback_port(), "hello");
            let probe = asm.replacen(
                marker,
                &format!("{marker}\n{base}\n  {bad}\n  syscall\n  xor edi,edi\n  jmp .Lexit"),
                1,
            );
            assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "{bad}");
        }
    }
    let poll = "  mov eax,7\n  lea rdi,[rip+.Lpollfd]\n  mov esi,1\n  mov edx,500";
    for bad in [
        "inc rdi",
        "mov rax,4294967296\n  add rdi,rax\n  mov eax,7",
        "mov esi,2",
        "mov rsi,4294967297",
        "mov edx,499",
        "mov edx,5001",
        "mov rdx,4294967796",
    ] {
        let asm = http_asm(free_loopback_port(), "hello");
        let probe = asm.replacen(
            marker,
            &format!("{marker}\n{poll}\n  {bad}\n  syscall\n  xor edi,edi\n  jmp .Lexit"),
            1,
        );
        assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "{bad}");
    }
    for nr in [0, 1, 3, 39, 41, 42, 49, 50, 54, 257, 0x4000002d] {
        let asm = http_asm(free_loopback_port(), "hello");
        let probe = asm.replacen(
            marker,
            &format!("{marker}\n  mov eax,{nr}\n  syscall\n  xor edi,edi\n  jmp .Lexit"),
            1,
        );
        assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "{nr}");
    }
}

fn html_asset_asm(port: u16, body: &str) -> String {
    let m = xeo_compiler::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"
    ))
    .unwrap();
    xeo_compiler::assembly_with_asset_loader(
        &format!("import std.web fn main(){{web.serveAsset({port},\"index.html\")}}"),
        Some(&m),
        |name| {
            assert_eq!(name, "index.html");
            Ok(body.to_owned())
        },
    )
    .unwrap()
    .1
}
fn html_response(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()
}
#[test]
fn native_embedded_asset_full_maximum_and_partial_chunk_progress() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let body = "é\0abc\r\n".repeat(2048);
    assert_eq!(body.len(), 16384);
    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let p = free_loopback_port();
    let asm = html_asset_asm(p, &body);
    let (s, r) = http_exchange(p, &asm, &[request], false);
    assert!(s.success(), "{s:?}");
    assert_eq!(r, html_response(&body));
    let p = free_loopback_port();
    let asm = html_asset_asm(p, &body);
    let marker = "  mov r10d, 0x4000";
    assert_eq!(asm.matches(marker).count(), 1);
    let partial = asm.replacen(
        marker,
        "  cmp rdx, 600\n  jbe 1f\n  mov edx, 600\n1:\n  mov r10d, 0x4000",
        1,
    );
    let (s, r) = http_exchange(p, &partial, &[request], false);
    assert!(s.success(), "{s:?}");
    assert_eq!(r, html_response(&body));
    let p = free_loopback_port();
    let asm = html_asset_asm(p, &body);
    let partial = asm.replacen(
        marker,
        "  cmp rdx, 128\n  jbe 1f\n  mov edx, 128\n1:\n  mov r10d, 0x4000",
        1,
    );
    let (s, r) = http_exchange(p, &partial, &[request], false);
    assert_eq!(s.code(), Some(74));
    assert_eq!(r, html_response(&body)[..4096]);
    let p = free_loopback_port();
    let asm = html_asset_asm(p, "<p>root</p>");
    let (s, r) = http_exchange(
        p,
        &asm,
        &[b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n"],
        true,
    );
    assert!(!s.success());
    assert!(r.is_empty());
}
#[test]
fn embedded_asset_profile_does_not_expand_kernel_authority() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let marker = "  # No application code or arbitrary syscall execution beyond this point.";
    for nr in [0, 1, 2, 3, 9, 41, 42, 49, 50, 54, 257, 437, 0x4000002c] {
        let asm = html_asset_asm(free_loopback_port(), "<p>hello</p>");
        let probe = asm.replacen(
            marker,
            &format!("{marker}\n  mov eax,{nr}\n  syscall\n  xor edi,edi\n  jmp .Lexit"),
            1,
        );
        assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "{nr}");
    }
    let asm = html_asset_asm(free_loopback_port(), "<p>hello</p>");
    let probe=asm.replacen(marker,&format!("{marker}\n  mov eax,44\n  mov edi,4\n  lea rsi,[rip+.Lsend_chunk]\n  mov edx,2049\n  mov r10d,0x4000\n  xor r8d,r8d\n  xor r9d,r9d\n  syscall\n  xor edi,edi\n  jmp .Lexit"),1);
    assert_eq!(run_probe_asm(&probe).status.signal(), Some(31));
}

fn many_asset_asm(port: u16, body: &str, budget: u8) -> String {
    let m = xeo_compiler::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"
    ))
    .unwrap();
    xeo_compiler::assembly_with_asset_loader(
        &format!("import std.web fn main(){{web.serveAssetMany({port},\"index.html\",{budget})}}"),
        Some(&m),
        |_| Ok(body.to_owned()),
    )
    .unwrap()
    .1
}
// Actual sequential peer connections, all against one exact approved port.
fn many_exchange(
    port: u16,
    asm: &str,
    requests: &[&[u8]],
) -> (std::process::ExitStatus, Vec<Vec<u8>>) {
    use std::{
        io::{Read, Write},
        net::TcpStream,
        thread,
        time::{Duration, Instant},
    };
    let (_d, exe) = link_asm(&diagnostic_listener_startup(asm));
    let mut child = {
        let _spawn_guard = PROCESS_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        release_reserved_port();
        Command::new(exe).spawn().unwrap()
    };
    let mut replies = Vec::new();
    for request in requests {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut peer = loop {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("server exited before next connection to {port}: {status:?}");
            }
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                break s;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        peer.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        peer.write_all(request).unwrap();
        let mut reply = Vec::new();
        if let Err(e) = peer.read_to_end(&mut reply) {
            assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ),
                "{e}"
            );
        }
        replies.push(reply);
    }
    let status = child.wait().unwrap();
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_err(),
        "service remained available past budget"
    );
    (status, replies)
}
const MANY_GOOD: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
#[test]
fn sequential_native_http_exact_count_and_clear_state() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let body = "é".repeat(8192);
    let p = free_loopback_port();
    let asm = many_asset_asm(p, &body, 16);
    let (status, replies) = many_exchange(p, &asm, &[MANY_GOOD; 16]);
    assert!(status.success(), "{status:?}");
    assert_eq!(replies, vec![html_response(&body); 16]);
    // A prior valid request must not supply missing Host or stale bytes for
    // the next peer. Also inspect the explicit scratch reset in test-only code.
    let p = free_loopback_port();
    let asm = many_asset_asm(p, "<p>fresh</p>", 3);
    let marker = "  jmp .Laccept_next";
    assert_eq!(asm.matches(marker).count(), 1);
    let inspected=asm.replacen(marker,"  xor eax,eax\n  lea rdi,[rip+.Lrequest]\n  mov ecx,4096+512+2048\n  repe scasb\n  jne .Lhttp_close_fail\n  jmp .Laccept_next",1);
    let (status, replies) = many_exchange(
        p,
        &inspected,
        &[MANY_GOOD, b"GET / HTTP/1.1\r\n\r\n", MANY_GOOD],
    );
    assert_eq!(status.code(), Some(76));
    assert_eq!(
        replies,
        vec![
            html_response("<p>fresh</p>"),
            vec![],
            html_response("<p>fresh</p>")
        ]
    );
}
#[test]
fn sequential_native_http_timeout_malformed_and_partial_failure_isolation() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let p = free_loopback_port();
    let asm = many_asset_asm(p, "<p>ok</p>", 4);
    let (status, replies) = many_exchange(
        p,
        &asm,
        &[
            b"GET /",
            b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            MANY_GOOD,
            MANY_GOOD,
        ],
    );
    assert_eq!(status.code(), Some(75));
    assert_eq!(
        replies,
        vec![
            vec![],
            vec![],
            html_response("<p>ok</p>"),
            html_response("<p>ok</p>")
        ]
    );
    let p = free_loopback_port();
    let asm = many_asset_asm(p, "<p>ok</p>", 2);
    let marker = "  mov r10d, 0x4000";
    assert_eq!(asm.matches(marker).count(), 1);
    let short=asm.replacen(marker,"  cmp DWORD PTR [rip+.Lremaining_connections],2\n  jne 1f\n  mov edx,1\n1:\n  mov r10d,0x4000",1);
    let (status, replies) = many_exchange(p, &short, &[MANY_GOOD, MANY_GOOD]);
    assert_eq!(status.code(), Some(74));
    assert_eq!(
        replies,
        vec![
            html_response("<p>ok</p>")[..32].to_vec(),
            html_response("<p>ok</p>")
        ]
    );
    // Waiting for the next accepted connection has its own fixed 5s budget.
    let p = free_loopback_port();
    let asm = many_asset_asm(p, "<p>ok</p>", 2);
    let (status, replies) = many_exchange(p, &asm, &[MANY_GOOD]);
    assert_eq!(status.code(), Some(75));
    assert_eq!(replies, vec![html_response("<p>ok</p>")]);
}
#[test]
fn sequential_native_http_close_failure_fails_closed_and_filter_scope() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let p = free_loopback_port();
    let asm = many_asset_asm(p, "<p>ok</p>", 2);
    let marker = ".Lhttp_close_peer:\n  mov eax, 3\n  mov edi, 4\n  syscall";
    assert_eq!(asm.matches(marker).count(), 1);
    // The real first close succeeds; repeat the exact permitted close in this
    // test-only mutation to obtain EBADF and ensure no next accept follows.
    let bad = asm.replacen(
        marker,
        &format!("{marker}\n  mov eax,3\n  mov edi,4\n  syscall"),
        1,
    );
    let (status, replies) = many_exchange(p, &bad, &[MANY_GOOD]);
    assert_eq!(status.code(), Some(77));
    assert_eq!(replies, vec![html_response("<p>ok</p>")]);
    let marker = "  # No application code or arbitrary syscall execution beyond this point.";
    for fd in [0u64, 1, 2, 3, 5, 4294967300] {
        let asm = many_asset_asm(free_loopback_port(), "x", 2);
        let probe = asm.replacen(
            marker,
            &format!(
                "{marker}\n  mov eax,3\n  mov rdi,{fd}\n  syscall\n  xor edi,edi\n  jmp .Lexit"
            ),
            1,
        );
        assert_eq!(
            run_probe_asm(&probe).status.signal(),
            Some(31),
            "close fd{fd}"
        );
    }
    let asm = many_asset_asm(free_loopback_port(), "x", 2);
    let probe=asm.replacen(marker,&format!("{marker}\n  mov eax,3\n  mov edi,4\n  syscall\n  cmp rax,-9\n  jne .Lsend_fail\n  xor edi,edi\n  jmp .Lexit"),1);
    assert!(run_probe_asm(&probe).status.success()); // fd4 absent before accept; filter admitted actual close
    for nr in [0, 1, 41, 42, 49, 50, 54, 257, 436, 0x40000003] {
        let asm = many_asset_asm(free_loopback_port(), "x", 2);
        let probe = asm.replacen(
            marker,
            &format!("{marker}\n  mov eax,{nr}\n  syscall\n  xor edi,edi\n  jmp .Lexit"),
            1,
        );
        assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "nr{nr}");
    }
}

fn site_asm(port: u16, budget: u8, bodies: [&str; 3]) -> String {
    let m = xeo_compiler::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"
    ))
    .unwrap();
    xeo_compiler::assembly_with_asset_loader(&format!("import std.web fn main(){{web.serveSite({port},{budget},\"home.html\",\"site.css\",\"script.js\")}}"),Some(&m),|name|Ok(match name{"home.html"=>bodies[0],"site.css"=>bodies[1],"script.js"=>bodies[2],_=>panic!("unexpected asset")}.to_owned())).unwrap().1
}
fn site_response(mime: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).into_bytes()
}
const SITE_CSS: &[u8] = b"GET /site.css HTTP/1.1\r\nHost: localhost\r\n\r\n";
const SITE_JS: &[u8] = b"GET /script.js HTTP/1.1\r\nHost: localhost\r\n\r\n";
#[test]
fn native_site_all_routes_maximum_snapshots_and_fragmentation() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let html = "é".repeat(8192);
    let css = "c".repeat(16384);
    let js = "j\0".repeat(8192);
    let p = free_loopback_port();
    let asm = site_asm(p, 6, [&html, &css, &js]);
    let (status, r) = many_exchange(
        p,
        &asm,
        &[SITE_JS, MANY_GOOD, SITE_CSS, SITE_CSS, SITE_JS, MANY_GOOD],
    );
    assert!(status.success(), "{status:?}");
    let hr = site_response("text/html", &html);
    let cr = site_response("text/css", &css);
    let jr = site_response("text/javascript", &js);
    assert_eq!(r, [jr.clone(), hr.clone(), cr.clone(), cr, jr, hr]);
    let p = free_loopback_port();
    let asm = site_asm(p, 1, ["h", "css", "j"]);
    let (status, r) = http_exchange(
        p,
        &asm,
        &[
            b"GET /site.",
            b"css HTTP/1.1\r",
            b"\nHost: localhost\r\n\r",
            b"\n",
        ],
        false,
    );
    assert!(status.success(), "{status:?}");
    assert_eq!(r, site_response("text/css", "css"));
}
#[test]
fn native_site_unknown_routes_and_selected_state_never_leak_across_peers() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let requests: [&[u8]; 16] = [
        SITE_CSS,
        b"GET /site.css HTTP/1.1\r\n\r\n",
        MANY_GOOD,
        b"GET /home.html HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /site.css?x HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /SITE.CSS HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /%73ite.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /../site.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET //site.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET http://localhost/site.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
        b"GET /site.css HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        b"GET /site.css HTTP/1.1\r\nHost: localhost\r\n\r\nX",
        SITE_JS,
        b"GET /script.js HTTP/1.1\r\nHost: localhost\r\nhOST: localhost\r\n\r\n",
        SITE_CSS,
        MANY_GOOD,
    ];
    let p = free_loopback_port();
    let asm = site_asm(p, 16, ["html", "css", "js"]);
    let marker = "  jmp .Laccept_next";
    assert_eq!(asm.matches(marker).count(), 1);
    let inspected=asm.replacen(marker,"  xor eax,eax\n  lea rdi,[rip+.Lrequest]\n  mov ecx,4096+512+2048+16\n  repe scasb\n  jne .Lhttp_close_fail\n  jmp .Laccept_next",1);
    let (status, r) = many_exchange(p, &inspected, &requests);
    assert_eq!(status.code(), Some(76));
    for (i, reply) in r.iter().enumerate() {
        let expected = match i {
            0 | 14 => site_response("text/css", "css"),
            2 | 15 => site_response("text/html", "html"),
            12 => site_response("text/javascript", "js"),
            _ => vec![],
        };
        assert_eq!(*reply, expected, "request {i}");
    }
}
#[test]
fn native_site_keeps_same_exact_kernel_authority() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let marker = "  # No application code or arbitrary syscall execution beyond this point.";
    for nr in [0, 1, 2, 9, 41, 42, 49, 50, 54, 257, 436, 437, 0x40000003] {
        let asm = site_asm(free_loopback_port(), 3, ["h", "c", "j"]);
        let probe = asm.replacen(
            marker,
            &format!("{marker}\n  mov eax,{nr}\n  syscall\n  xor edi,edi\n  jmp .Lexit"),
            1,
        );
        assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "nr{nr}");
    }
    for fd in [3u64, 5, 4294967300] {
        let asm = site_asm(free_loopback_port(), 3, ["h", "c", "j"]);
        let probe = asm.replacen(
            marker,
            &format!(
                "{marker}\n  mov eax,3\n  mov rdi,{fd}\n  syscall\n  xor edi,edi\n  jmp .Lexit"
            ),
            1,
        );
        assert_eq!(run_probe_asm(&probe).status.signal(), Some(31), "fd{fd}");
    }
}

#[test]
fn native_verified_functions_agree_with_all_finite_valuations() {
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
    let (ir, asm) = assembly(src).unwrap();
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
fn native_precondition_gate_matches_all_admitted_inputs() {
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
    let (ir, asm) = assembly(src).unwrap();
    assert_eq!(
        ir.proofs.iter().map(|p| p.admitted).collect::<Vec<_>>(),
        [65280, 255, 255]
    );
    assert_eq!(asm.matches("jz .Lcontract_fail").count(), 3);
    let out = run_asm(&asm);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"65280\nadmitted native differential complete\n"
    );
}
#[test]
fn native_false_precondition_is_fatal_before_body_even_from_other_callers() {
    let bads=[
        "import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(\"before\") io.println(inc(UInt8(255))) io.println(\"after\")}",
        "import std.io fn div(a:UInt8,b:UInt8)->UInt8 requires b!=0 ensures result<=a{return a/b} fn relay(x:UInt8)->UInt8{return div(UInt8(1),x)} fn main(){io.println(\"before\") io.println(relay(UInt8(0)))}",
        "import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn invoke<T>(v:T)->UInt8{return inc(UInt8(v))} fn main(){io.println(\"before\") io.println(invoke::<UInt8>(255))}",
        "import std.io type E=distinct Int fn fail() throws E{throw E(1)} fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(\"before\") try{io.println(inc(UInt8(255))) fail()}catch E{io.println(\"caught\")}}",
        "import std.io fn arg()->UInt8{io.println(\"before\") return 255} fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(inc(arg()))}",
    ];
    for src in bads {
        let out = run(src);
        assert_eq!(out.status.code(), Some(78), "{src}: {:?}", out.status);
        assert_eq!(out.stdout, b"before\n");
    }
    let valid=run("import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn main(){io.println(inc(UInt8(254)))}");
    assert!(valid.status.success());
    assert_eq!(valid.stdout, b"255\n");
    let bad=run("fn guarded(x:Int8)->Int8 requires x!=-128 ensures result == -x{return -x} fn main(){let z=guarded(Int8(-128))}");
    assert_eq!(bad.status.code(), Some(78));
}

#[test]
fn fixed_array_native_copy_return_index_length_and_struct_stride() {
    let out = run(include_str!("../../examples/fixed_arrays.xeo"));
    assert!(out.status.success());
    assert_eq!(out.stdout, b"10\n20\n30\n40\n65\n");
    let out = run(r#"import std.io
        type Amount=distinct UInt64
        struct Rate {cents:UInt64 fee:UInt16}
        fn make()->[UInt64;4]{io.println("base") return [10,20,30,40]}
        fn index()->UInt64{io.println("index") return 2}
        fn rows()->[Rate;2]{return [Rate(cents:42,fee:3),Rate(cents:58,fee:7)]}
        fn select(a:[Rate;2],i:UInt64)->Rate{return a[i]}
        fn total(a:[UInt64;2])->UInt64{return a[0]+a[1]}
        fn main(){
            io.println(make()[index()])
            io.println(make().len)
            var a:[UInt64;2]=[8,9]
            let b=a
            a=[40,41]
            io.println(b[1])
            io.println(a[1])
            io.println(total([100,200]))
            let row=select(rows(),1)
            io.println(row.cents)
            io.println(row.fee)
            let records=rows()
            io.println(records[0].fee)
            let signed:[Int8;2]=[-128,127]
            io.println(signed[0])
            let flags:[Bool;2]=[false,true]
            io.println(flags[1])
            let amounts:[Amount;2]=[Amount(5),Amount(18446744073709551615)]
            io.println(unwrap(amounts[1]))
        }"#);
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(
        out.stdout,
        b"base\nindex\n30\nbase\n4\n9\n41\n300\n58\n7\n3\n-128\ntrue\n18446744073709551615\n"
    );
}
#[test]
fn fixed_array_native_dynamic_bounds_trap_before_later_effects() {
    for i in [2u64, 3, 18446744073709551615] {
        let s=format!("import std.io fn access(a:[UInt64;2],i:UInt64)->UInt64{{return a[i]}} fn main(){{io.println(access([7,8],{i})) io.println(99)}}");
        let out = run(&s);
        assert_eq!(out.status.code(), Some(70));
        assert!(out.stdout.is_empty());
    }
    let out=run("import std.io fn access(a:[UInt64;2],i:UInt64)->UInt64{return a[i]} fn main(){io.println(access([7,8],0)) io.println(access([7,8],1))}");
    assert!(out.status.success());
    assert_eq!(out.stdout, b"7\n8\n");
}

fn heap_assembly(source: &str, pages: u8) -> String {
    let m = xeo_compiler::manifest::Manifest::parse(&format!(
        "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n[memory.heap]\npages={pages}"
    ))
    .unwrap();
    xeo_compiler::assembly_with_manifest(source, Some(&m))
        .unwrap()
        .1
}
#[test]
fn owned_heap_native_scope_move_copy_and_exception_reclaim() {
    let out = run_asm(&heap_assembly(
        include_str!("../../examples/owned_heap/main.xeo"),
        1,
    ));
    assert!(out.status.success());
    assert_eq!(out.stdout, b"30\n45\n1000\n");
    let source = r#"import std.io
        import std.heap
        type Fault=distinct UInt64
        fn fail(n:UInt64) throws Fault {
            let work=heap.box(n)
            throw Fault(n)
        }
        fn early()->UInt64{
            let unused=heap.box(UInt64(42))
            return 42
        }
        fn main(){
            let retained=heap.box(UInt64(123))
            var n:UInt64=0
            while n<1000{
                try{
                    let first=heap.box(n)
                    let second=heap.box(n+1)
                    fail(n)
                }catch Fault as err{
                    let a=heap.box(unwrap(err))
                    let b=heap.box(n)
                    let c=heap.box(n)
                }finally{
                    let clean=heap.box(n)
                    n+=1
                }
            }
            io.println(n)
            io.println(heap.unbox(retained))
            var j:UInt64=0
            while j<1000 { let a=early() j+=1 }
            io.println(j)
            var h=heap.box(UInt64(9))
            h=heap.box(UInt64(10))
            io.println(heap.unbox(h))
            let data:[UInt64;2]=[7,8]
            let first=heap.unbox(heap.box(data))
            let later:[UInt64;2]=[19,20]
            let again=heap.box(later)
            io.println(first[1])
            io.println(heap.unbox(again)[1])
        }"#;
    let out = run_asm(&heap_assembly(source, 1));
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"1000\n123\n1000\n10\n8\n20\n");
}
#[test]
fn owned_heap_native_exact_capacity_and_budget() {
    for pages in [1, 2, 16] {
        let n = usize::from(pages) * 4;
        let body = (0..n)
            .map(|i| format!("let h{i}=heap.box(UInt64({i})) "))
            .collect::<String>();
        let src = format!(
            "import std.heap import std.io fn main(){{{body} io.println(heap.unbox(h{}))}}",
            n - 1
        );
        let out = run_asm(&heap_assembly(&src, pages));
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("{}\n", n - 1)
        );
        let src = format!("import std.heap fn main(){{{body} let overflow=heap.box(UInt64(1))}}");
        assert_eq!(run_asm(&heap_assembly(&src, pages)).status.code(), Some(98));
    }
}
#[test]
fn owned_heap_native_stale_invalid_generation_and_zeroized_block_probes() {
    let asm = heap_assembly("import std.heap fn main(){let h=heap.box(UInt64(42))}", 1);
    let probe = |body: &str| run_asm(&asm.replacen(".Lfn0:\n", &format!(".Lfn0:\n{body}\n"), 1));
    for handle in [0u64, 1, 128, 133, u64::MAX] {
        let out = probe(&format!(
            "  mov rdi, {handle}\n  call .Lheap_release\n  ud2"
        ));
        assert_eq!(out.status.code(), Some(97), "handle {handle}");
    }
    // Stale generation: allocate/release/reuse deterministic first slot;
    // the original handle must not be accepted for the new occupant.
    let stale = r#"  sub rsp,16
  mov QWORD PTR [rsp],42
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  mov [rsp+8],rax
  mov rdi,rax
  call .Lheap_release
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  mov rdi,[rsp+8]
  call .Lheap_release
  ud2"#;
    assert_eq!(probe(stale).status.code(), Some(97));
    let wrong_size = r#"  sub rsp,16
  mov QWORD PTR [rsp],42
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  mov rdi,rax
  mov rsi,rsp
  mov edx,2
  call .Lheap_consume
  ud2"#;
    assert_eq!(probe(wrong_size).status.code(), Some(97));
    let null_source = "  xor edi,edi\n  mov esi,1\n  call .Lheap_allocate\n  ud2";
    assert_eq!(probe(null_source).status.code(), Some(97));
    let null_destination = r#"  sub rsp,16
  mov QWORD PTR [rsp],42
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  mov rdi,rax
  xor esi,esi
  mov edx,1
  call .Lheap_consume
  ud2"#;
    assert_eq!(probe(null_destination).status.code(), Some(97));
    let clear = r#"  sub rsp,512
  cld
  mov rdi,rsp
  mov ecx,64
  mov rax,-1
  rep stosq
  mov rdi,rsp
  mov esi,64
  call .Lheap_allocate
  mov rdi,rax
  call .Lheap_release
  mov r10,[rip+.Lheap_base]
  cmp QWORD PTR [r10+8],0
  jne .Lheap_invalid
  lea rdi,[r10+16]
  xor eax,eax
  mov ecx,64
  repe scasq
  jne .Lheap_invalid
  xor edi,edi
  jmp .Lexit"#;
    assert_eq!(probe(clear).status.code(), Some(0));
    let generation = r#"  mov r10,[rip+.Lheap_base]
  mov rax,0x1fffffffffffffe
  mov [r10],rax
  sub rsp,16
  mov QWORD PTR [rsp],7
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  mov r9,0xffffffffffffff81
  cmp rax,r9
  jne .Lheap_invalid
  mov rdi,rax
  call .Lheap_release
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  cmp rax,130
  jne .Lheap_invalid
  xor edi,edi
  jmp .Lexit"#;
    assert_eq!(probe(generation).status.code(), Some(0));
    let retired = r#"  mov r10,[rip+.Lheap_base]
  mov rax,0x1ffffffffffffff
  mov [r10],rax
  mov [r10+1024],rax
  mov [r10+2048],rax
  mov [r10+3072],rax
  sub rsp,16
  mov rdi,rsp
  mov esi,1
  call .Lheap_allocate
  ud2"#;
    assert_eq!(probe(retired).status.code(), Some(98));
}
#[test]
fn owned_heap_native_postfilter_memory_syscalls_denied() {
    let asm = heap_assembly("import std.heap fn main(){let h=heap.box(1)}", 1);
    for nr in [9, 10, 11, 12, 135] {
        let text=asm.replacen(".Lfn0:\n",&format!(".Lfn0:\n  mov eax,{nr}\n  xor edi,edi\n  xor esi,esi\n  xor edx,edx\n  xor r10d,r10d\n  xor r8d,r8d\n  xor r9d,r9d\n  syscall\n  ud2\n"),1);
        assert_eq!(run_asm(&text).status.signal(), Some(31), "syscall {nr}");
    }
    let bad = asm.replacen(
        "  mov esi, 4096\n  mov edx, 3",
        "  xor esi, esi\n  mov edx, 3",
        1,
    );
    assert_eq!(run_asm(&bad).status.code(), Some(125));
    let absent = heap_assembly("import std.heap fn main(){}", 1);
    assert!(!absent.contains(".Lheap_base"));
    assert!(!absent.contains(".Lheap_allocate"));
}
#[test]
fn owned_heap_actual_mapping_rw_nonexec_and_sandbox_active() {
    use std::io::{BufRead, BufReader};
    let asm = heap_assembly(
        "import std.heap import std.io fn main(){let h=heap.box(42) io.println(123) while true{}}",
        2,
    );
    let (_dir, exe) = link_asm(&asm);
    let mut child = {
        let _guard = PROCESS_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        Command::new(&exe)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut marker = String::new();
    let marker_result = BufReader::new(child.stdout.take().unwrap()).read_line(&mut marker);
    let maps = fs::read_to_string(format!("/proc/{}/maps", child.id()));
    let status = fs::read_to_string(format!("/proc/{}/status", child.id()));
    let _ = child.kill();
    child.wait().unwrap();
    marker_result.unwrap();
    let maps = maps.unwrap();
    let status = status.unwrap();
    assert_eq!(marker, "123\n");
    assert!(status.lines().any(|line| line.trim() == "Seccomp:\t2"));
    let anonymous = maps
        .lines()
        .filter_map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() != 5 {
                return None;
            }
            let (lo, hi) = fields[0].split_once('-')?;
            Some((
                u64::from_str_radix(hi, 16).ok()? - u64::from_str_radix(lo, 16).ok()?,
                fields[1],
            ))
        })
        .collect::<Vec<_>>();
    assert_eq!(
        anonymous
            .iter()
            .filter(|(bytes, perms)| *bytes == 8192 && *perms == "rw-p")
            .count(),
        1,
        "{maps}"
    );
    assert!(
        !anonymous.iter().any(|(_, perms)| perms.contains('x')),
        "{maps}"
    );
}

#[test]
fn owned_heap_native_full_word_copy_mixed_cleanup_and_capacity_rebind() {
    let rows = (0..16)
        .map(|i| format!("Four(a:{i},b:{},c:{},d:{})", i + 1, i + 2, i + 3))
        .collect::<Vec<_>>()
        .join(",");
    let src=format!("import std.heap import std.io struct Four{{a:UInt64 b:UInt64 c:UInt64 d:UInt64}} fn copy(v:[Four;16])->[Four;16]{{let h=heap.box(v) let spare=heap.box(UInt64(7)) let arena=allocate(8) return heap.unbox(h)}} fn main(){{let v:[Four;16]=[{rows}] let result=copy(v) io.println(result[0].a) io.println(result[15].d) var i:UInt64=0 while i<1000{{let a=allocate(i) let h=heap.box(i) let b=allocate(i) let j=heap.box(i) i+=1}} io.println(i)}}");
    let out = run_asm(&heap_assembly(&src, 1));
    assert!(out.status.success(), "{:?}", out.status);
    assert_eq!(out.stdout, b"0\n18\n1000\n");
    let out=run_asm(&heap_assembly("import std.heap fn main(){var a=heap.box(1) let b=heap.box(2) let c=heap.box(3) let d=heap.box(4) a=heap.box(5)}",1));
    assert_eq!(out.status.code(), Some(98));
}

#[test]
fn inferred_local_loans_actual_native_mutation_and_last_use() {
    let out = run(include_str!("../../examples/inferred_loans.xeo"));
    assert!(out.status.success());
    assert_eq!(out.stdout, b"42\n68\n68\n0\n1\n2\n");
    let out = run(r#"import std.io
        type Fault=distinct Int
        fn fail() throws Fault{throw Fault(7)}
        fn f()->Int {
            var x=42
            let view=&x
            try{return 9}finally{io.println(*view)}
        }
        fn main(){
            var x=42
            let r=&x
            try{fail()}catch Fault{io.println(*r)}finally{io.println(*r)}
            x=58
            let edit=&mut x
            try{*edit+=10 fail()}catch Fault{io.println(*edit)}finally{*edit+=1}
            io.println(x)
            try{let short=&mut x; *short+=1 fail()}catch Fault{x+=1}
            io.println(x)
            io.println(f())
        }"#);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"42\n42\n68\n69\n71\n42\n9\n");
}
