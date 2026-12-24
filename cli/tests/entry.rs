#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
static NETWORK_FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());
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
struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "xeo-cli-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_xeo"))
}
const GOOD: &str = "import std.io fn main(){io.println(\"Hello, Xeo!\")}";
#[test]
fn builds_and_runs_real_elf_reproducibly() {
    let d = Dir::new();
    let s = d.0.join("hello.xeo");
    fs::write(&s, GOOD).unwrap();
    let out = cmd().arg("build").arg(&s).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = d.0.join("build/hello");
    let bytes = fs::read(&exe).unwrap();
    assert_eq!(&bytes[..4], b"\x7fELF");
    assert!(bytes.len() < 50_000);
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"Hello, Xeo!\n");
    let out = cmd().arg("build").arg(&s).output().unwrap();
    assert!(out.status.success());
    assert_eq!(fs::read(exe).unwrap(), bytes);
    for suffix in ["security", "verification", "sbom", "provenance"] {
        let report = fs::read_to_string(d.0.join(format!("build/hello.{suffix}.json"))).unwrap();
        assert!(report.contains("executable_sha256"));
        if suffix == "security" {
            assert!(report.contains("seccomp-BPF"))
        }
        if suffix == "verification" {
            assert!(report.contains("\"formal_verification\": \"unsupported\""))
        }
    }
}
#[test]
fn no_stale_execution_on_failed_run() {
    let d = Dir::new();
    let s = d.0.join("old.xeo");
    fs::write(&s, GOOD).unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&s)
        .output()
        .unwrap()
        .status
        .success());
    fs::write(&s, "fn main(){io.println(\"wrong\")}").unwrap();
    let out = cmd().arg("run").arg(&s).output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SEC-002"));
}
#[test]
fn compiler_alias_and_manifest_rejection() {
    let d = Dir::new();
    let s = d.0.join("hello.xeo");
    fs::write(&s, GOOD).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&s)
        .arg("-o")
        .arg(d.0.join("custom"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(d.0.join("custom").is_file());
    fs::write(d.0.join("xeo.toml"), "[network.inbound]\ntcp = [9000]").unwrap();
    let out = cmd().arg("check").arg(s).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SEC-004"));
}

fn field(report: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    report
        .split_once(&needle)
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}
fn hash(path: &std::path::Path) -> String {
    let out = Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}
#[test]
fn manifest_policy_is_embedded_reproducible_and_reports_cannot_expand_it() {
    use xeo_compiler::manifest::Manifest;
    let d = Dir::new();
    let source = d.0.join("a.xeo");
    let manifest = d.0.join("xeo.toml");
    let exe = d.0.join("build/a");
    let report = d.0.join("build/a.security.json");
    let policy = "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n";
    fs::write(&source, GOOD).unwrap();
    fs::write(&manifest, policy).unwrap();
    assert!(cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let b = fs::read(&exe).unwrap();
    let r = fs::read_to_string(&report).unwrap();
    assert!(r.contains("\"manifest_stdout_approved\": true"));
    assert!(r.contains("\"stdout_authorized\": true"));
    assert_eq!(field(&r, "executable_sha256"), hash(&exe));
    assert_eq!(field(&r, "manifest_source_sha256"), hash(&manifest));
    let canon = Manifest::parse(policy).unwrap().canonical_policy(true);
    let canon_file = d.0.join("canonical");
    fs::write(&canon_file, &canon).unwrap();
    let digest = hash(&canon_file);
    assert_eq!(field(&r, "effective_manifest_sha256"), digest);
    let needle = format!("XEO_CAPABILITY_POLICY_V1\0{canon}\0{digest}\0");
    let offset = b
        .windows(needle.len())
        .position(|w| w == needle.as_bytes())
        .unwrap();
    // Confirm actual file bytes are inside one loaded read-only segment.
    let ph = u64::from_le_bytes(b[32..40].try_into().unwrap()) as usize;
    let n = u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    let mut read_only = false;
    for i in 0..n {
        let p = ph + i * 56;
        let kind = u32::from_le_bytes(b[p..p + 4].try_into().unwrap());
        let flags = u32::from_le_bytes(b[p + 4..p + 8].try_into().unwrap());
        let o = u64::from_le_bytes(b[p + 8..p + 16].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(b[p + 32..p + 40].try_into().unwrap()) as usize;
        if kind == 1 && o <= offset && offset + needle.len() <= o + len {
            assert_eq!(flags, 4);
            read_only = true;
        }
    }
    assert!(read_only);
    assert_eq!(
        Command::new(&exe).output().unwrap().stdout,
        b"Hello, Xeo!\n"
    );
    fs::write(&manifest,"# same permission, other formatting\r\n[console]\r\nstdout = true\r\n[security]\r\ndefault = \"deny\"\r\n").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&exe).unwrap(), b);
    let r2 = fs::read_to_string(&report).unwrap();
    assert_eq!(field(&r2, "effective_manifest_sha256"), digest);
    assert_ne!(
        field(&r2, "manifest_source_sha256"),
        field(&r, "manifest_source_sha256")
    );
    // Approved without import is not an effective grant; changing approval
    // changes canonical evidence even though both native policies deny write.
    fs::write(&source, "fn main(){}").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let unused = fs::read(&exe).unwrap();
    let unused_r = fs::read_to_string(&report).unwrap();
    assert!(unused_r.contains("\"manifest_stdout_approved\": true"));
    assert!(unused_r.contains("\"stdout_authorized\": false"));
    fs::write(&manifest, "[security]\ndefault=\"deny\"\n").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let denied = fs::read(&exe).unwrap();
    assert_ne!(unused, denied);
    assert!(fs::read_to_string(&report)
        .unwrap()
        .contains("\"stdout_authorized\": false"));
    fs::write(
        &report,
        "{\"stdout_authorized\":true,\"inbound_tcp_ports\":[9000]}",
    )
    .unwrap();
    fs::write(&manifest, policy).unwrap();
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    assert_eq!(fs::read(&exe).unwrap(), denied);
}
#[test]
fn manifest_and_source_discovery_fail_closed() {
    use std::os::unix::fs::symlink;
    let d = Dir::new();
    let project = d.0.join("project");
    fs::create_dir(&project).unwrap();
    let source = project.join("a.xeo");
    let m = project.join("xeo.toml");
    let good = "[security]\ndefault=\"deny\"\n[console]\nstdout=true\n";
    fs::write(&source, GOOD).unwrap();
    fs::write(&m, "[security]\ndefault=\"deny\"").unwrap();
    for sub in ["check", "build", "run"] {
        let out = cmd().arg(sub).arg(&source).output().unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("SEC-005"));
        assert!(out.stdout.is_empty());
    }
    let out = Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&source)
        .output()
        .unwrap();
    assert!(!out.status.success());
    fs::write(&m, good).unwrap();
    assert!(cmd()
        .arg("check")
        .arg(project.join("./a.xeo"))
        .output()
        .unwrap()
        .status
        .success());
    fs::write(d.0.join("xeo.toml"), good).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::remove_file(d.0.join("xeo.toml")).unwrap();
    let alias = d.0.join("alias");
    symlink(&project, &alias).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(alias.join("a.xeo"))
        .output()
        .unwrap()
        .status
        .success());
    let source_alias = project.join("link.xeo");
    symlink(&source, &source_alias).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source_alias)
        .output()
        .unwrap()
        .status
        .success());
    let out = cmd()
        .arg("build")
        .arg(&source)
        .arg("-o")
        .arg(&m)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(fs::read_to_string(&m).unwrap(), good);
    fs::remove_file(&m).unwrap();
    let target = project.join("other");
    fs::write(&target, good).unwrap();
    symlink(&target, &m).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::remove_file(&target).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::remove_file(&m).unwrap();
    fs::create_dir(&m).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::remove_dir(&m).unwrap();
    assert!(Command::new("mkfifo").arg(&m).status().unwrap().success());
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::remove_file(&m).unwrap();
    fs::write(&m, b"\xff\xfe").unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::write(&m, "#".repeat(16 * 1024 + 1)).unwrap();
    assert!(!cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    fs::remove_file(&m).unwrap();
    // Legacy bootstrap remains possible, only if no manifest exists.
    assert!(cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn actual_loopback_listener_manifest_and_inherited_descriptor_isolation() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    use std::{
        io::Read,
        net::TcpStream,
        thread,
        time::{Duration, Instant},
    };
    let d = Dir::new();
    let reserve = reserve_test_port();
    let port = reserve.local_addr().unwrap().port();
    let source = d.0.join("server.xeo");
    let manifest = d.0.join("xeo.toml");
    fs::write(
        &manifest,
        format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]"),
    )
    .unwrap();
    fs::write(&source, "fn main(){}").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let binary = d.0.join("build/server");
    let report = d.0.join("build/server.security.json");
    let unused = fs::read_to_string(&report).unwrap();
    assert!(unused.contains("\"inbound_tcp_ports\": []"));
    assert!(Command::new(&binary).output().unwrap().status.success()); // occupied port, no bind
    fs::write(
        &source,
        format!("import std.net fn main(){{net.serve({port},\"literal payload\")}}"),
    )
    .unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let r = fs::read_to_string(&report).unwrap();
    assert!(r.contains(&format!("\"inbound_tcp_ports\": [{port}]")));
    assert!(r.contains("\"inbound_bind_address\": \"127.0.0.1\""));
    let canonical =
        xeo_compiler::manifest::Manifest::parse(&fs::read_to_string(&manifest).unwrap())
            .unwrap()
            .canonical_policy_with_listener(false, Some(port));
    let evidence = d.0.join("canonical-listener");
    fs::write(&evidence, &canonical).unwrap();
    let digest = hash(&evidence);
    assert_eq!(field(&r, "effective_manifest_sha256"), digest);
    let marker = format!("XEO_CAPABILITY_POLICY_V1\0{canonical}\0{digest}\0");
    assert!(fs::read(&binary)
        .unwrap()
        .windows(marker.len())
        .any(|w| w == marker.as_bytes()));

    assert!(r.contains("\"stdout_authorized\": false"));
    assert_eq!(
        Command::new(&binary).output().unwrap().status.code(),
        Some(125)
    ); // actual bind conflict
    drop(reserve);
    for fd in 0..3 {
        let shell = format!("exec {fd}<&-; exec \"$1\"");
        assert_eq!(
            Command::new("sh")
                .args(["-c", &shell, "test"])
                .arg(&binary)
                .output()
                .unwrap()
                .status
                .code(),
            Some(125)
        );
    }
    // Reports and manifest changed after compilation do not change embedded
    // native authority: executable still binds exactly original port.
    fs::write(&manifest, "[security]\ndefault=\"deny\"").unwrap();
    fs::write(
        &report,
        "{\"inbound_tcp_ports\":[1],\"stdout_authorized\":true}",
    )
    .unwrap();
    let mut child = Command::new("sh")
        .args(["-c", "exec 3</dev/null 4</dev/null; exec \"$1\"", "test"])
        .arg(&binary)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let hex = format!("0100007F:{port:04X}");
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("listener failed before connection: {status:?}");
        }
        let entries = fs::read_to_string("/proc/net/tcp").unwrap();
        if entries.lines().any(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            fields.get(1) == Some(&hex.as_str()) && fields.get(3) == Some(&"0A")
        }) {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("loopback listener never became ready");
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"literal payload");
    assert!(child.wait().unwrap().success());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[test]
fn http_policy_profile_and_evidence_differ_from_raw_listener() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    use std::{
        io::{Read, Write},
        net::TcpStream,
        thread,
        time::{Duration, Instant},
    };
    let d = Dir::new();
    let reserve = reserve_test_port();
    let port = reserve.local_addr().unwrap().port();
    let source = d.0.join("server.xeo");
    let manifest = d.0.join("xeo.toml");
    let raw = format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]");
    fs::write(&manifest, &raw).unwrap();
    let m = xeo_compiler::manifest::Manifest::parse(&raw).unwrap();
    let binary = d.0.join("build/server");
    let report = d.0.join("build/server.security.json");
    let evidence = d.0.join("canonical");
    let mut hashes = Vec::new();
    for (module, canonical) in [
        ("net", m.canonical_policy_with_listener(false, Some(port))),
        ("web", m.canonical_policy_with_http(port)),
    ] {
        fs::write(
            &source,
            format!("import std.{module} fn main(){{{module}.serve({port},\"hello\")}}"),
        )
        .unwrap();
        assert!(cmd()
            .arg("build")
            .arg(&source)
            .output()
            .unwrap()
            .status
            .success());
        let r = fs::read_to_string(&report).unwrap();
        fs::write(&evidence, &canonical).unwrap();
        let digest = hash(&evidence);
        assert_eq!(field(&r, "effective_manifest_sha256"), digest);
        let marker = format!("XEO_CAPABILITY_POLICY_V1\0{canonical}\0{digest}\0");
        assert!(fs::read(&binary)
            .unwrap()
            .windows(marker.len())
            .any(|w| w == marker.as_bytes()));
        assert_eq!(
            field(&r, "profile"),
            if module == "web" {
                "loopback-http-one-shot"
            } else {
                "loopback-one-shot"
            }
        );
        assert_eq!(r.contains("recvfrom"), module == "web");
        hashes.push(digest);
    }
    assert_ne!(hashes[0], hashes[1]);
    let first = fs::read(&binary).unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(first, fs::read(&binary).unwrap());
    assert_eq!(
        Command::new(&binary).output().unwrap().status.code(),
        Some(125)
    );
    drop(reserve);
    let mut child = Command::new(&binary).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut peer = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(child.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    };
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes,b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello");
    assert!(child.wait().unwrap().success());
}

#[test]
fn embedded_asset_cli_path_snapshot_provenance_and_reproducibility() {
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    use std::{
        io::{Read, Write},
        net::TcpStream,
        os::unix::fs::symlink,
        thread,
        time::{Duration, Instant},
    };
    let d = Dir::new();
    let reserve = reserve_test_port();
    let port = reserve.local_addr().unwrap().port();
    let source = d.0.join("server.xeo");
    let manifest = d.0.join("xeo.toml");
    let asset = d.0.join("index.html");
    let raw = format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]");
    fs::write(&manifest, &raw).unwrap();
    let valid = format!("import std.web fn main(){{web.serveAsset({port},\"index.html\")}}");
    fs::write(&source, &valid).unwrap();
    let bad = |cmdname: &str| {
        let out = cmd().arg(cmdname).arg(&source).output().unwrap();
        assert!(!out.status.success(), "{cmdname} succeeded unexpectedly");
    };
    bad("check");
    bad("build");
    bad("run");
    assert!(!Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let outside = d.0.join("other.html");
    fs::write(&outside, "outside").unwrap();
    symlink(&outside, &asset).unwrap();
    bad("check");
    fs::remove_file(&asset).unwrap();
    fs::hard_link(&outside, &asset).unwrap();
    bad("build");
    fs::remove_file(&asset).unwrap();
    fs::create_dir(&asset).unwrap();
    bad("check");
    fs::remove_dir(&asset).unwrap();
    assert!(Command::new("mkfifo")
        .arg(&asset)
        .status()
        .unwrap()
        .success());
    bad("check");
    fs::remove_file(&asset).unwrap();
    for data in [vec![], vec![0xff, 0xfe], vec![b'x'; 16385]] {
        fs::write(&asset, data).unwrap();
        bad("check");
        bad("build");
    }
    let body = "<!doctype html>\n<p>café 🌊</p>\0\n";
    fs::write(&asset, body).unwrap();
    for name in [
        "../index.html",
        "/index.html",
        "folder/index.html",
        ".html",
        "index.htm",
    ] {
        fs::write(
            &source,
            format!("import std.web fn main(){{web.serveAsset({port},\"{name}\")}}"),
        )
        .unwrap();
        bad("check");
    }
    fs::write(&source, &valid).unwrap();
    assert!(cmd()
        .arg("check")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!cmd()
        .arg("build")
        .arg(&source)
        .arg("-o")
        .arg(&asset)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&asset).unwrap(), body.as_bytes());
    assert!(Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    let exe = d.0.join("build/server");
    let bytes = fs::read(&exe).unwrap();
    let security = d.0.join("build/server.security.json");
    let provenance = d.0.join("build/server.provenance.json");
    let sec = fs::read_to_string(&security).unwrap();
    assert_eq!(field(&sec, "profile"), "loopback-http-asset-one-shot");
    assert!(sec.contains("\"filesystem_read\": []"));
    let canonical = xeo_compiler::manifest::Manifest::parse(&raw)
        .unwrap()
        .canonical_policy_with_html_asset(port);
    let canonical_path = d.0.join("canonical");
    fs::write(&canonical_path, &canonical).unwrap();
    let phash = hash(&canonical_path);
    assert_eq!(field(&sec, "effective_manifest_sha256"), phash);
    let ahash = hash(&asset);
    let marker = format!(
        "XEO_EMBEDDED_ASSET_V1\0index.html\0{}\0{ahash}\0",
        body.len()
    );
    assert!(bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
    let prov = fs::read_to_string(&provenance).unwrap();
    assert!(prov.contains(&format!("\"embedded_asset\": {{\"name\": \"index.html\", \"sha256\": \"{ahash}\", \"bytes\": {}, \"mime\": \"text/html; charset=utf-8\"}}",body.len())));
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&exe).unwrap(), bytes);
    let copy = d.0.join("old-executable");
    fs::copy(&exe, &copy).unwrap();
    fs::write(&asset, "changed").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&source)
        .output()
        .unwrap()
        .status
        .success());
    assert_ne!(fs::read(&exe).unwrap(), bytes);
    assert_eq!(
        field(
            &fs::read_to_string(&security).unwrap(),
            "effective_manifest_sha256"
        ),
        phash
    );
    assert_eq!(fs::read(&copy).unwrap(), bytes);
    fs::remove_file(&asset).unwrap();
    let updated = fs::read(&exe).unwrap();
    bad("run");
    assert_eq!(fs::read(&exe).unwrap(), updated);
    drop(reserve);
    let mut child = Command::new(&copy).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut peer = loop {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
            break s;
        }
        assert!(child.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    };
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received,format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes());
    assert!(child.wait().unwrap().success());
}

#[test]
fn sequential_asset_cli_policy_count_bound_and_exact_two_clients() {
    use std::{
        io::{Read, Write},
        net::TcpStream,
        thread,
        time::{Duration, Instant},
    };
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let d = Dir::new();
    let reserve = reserve_test_port();
    let port = reserve.local_addr().unwrap().port();
    let src = d.0.join("server.xeo");
    let asset = d.0.join("index.html");
    let manifest = d.0.join("xeo.toml");
    let raw = format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]");
    fs::write(&manifest, &raw).unwrap();
    fs::write(&asset, "<p>both</p>").unwrap();
    let m = xeo_compiler::manifest::Manifest::parse(&raw).unwrap();
    let exe = d.0.join("build/server");
    let secfile = d.0.join("build/server.security.json");
    let canonical = d.0.join("policy");
    let mut hashes = Vec::new();
    for count in [1, 2] {
        fs::write(
            &src,
            format!(
                "import std.web fn main(){{web.serveAssetMany({port},\"index.html\",{count})}}"
            ),
        )
        .unwrap();
        assert!(cmd()
            .arg("build")
            .arg(&src)
            .output()
            .unwrap()
            .status
            .success());
        let bytes = fs::read(&exe).unwrap();
        let sec = fs::read_to_string(&secfile).unwrap();
        assert_eq!(field(&sec, "profile"), "loopback-http-asset-sequential");
        assert!(sec.contains(&format!("\"connection_budget\": {count}")));
        assert!(sec.contains("close(fd=4)"));
        let policy = m.canonical_policy_with_html_asset_many(port, count);
        fs::write(&canonical, &policy).unwrap();
        let phash = hash(&canonical);
        assert_eq!(field(&sec, "effective_manifest_sha256"), phash);
        let marker = format!("XEO_CAPABILITY_POLICY_V1\0{policy}\0{phash}\0");
        assert!(bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
        hashes.push((phash, bytes));
    }
    assert_ne!(hashes[0], hashes[1]);
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&exe).unwrap(), hashes[1].1);
    fs::write(
        &src,
        format!("import std.web fn main(){{web.serveAssetMany({port},\"index.html\",17)}}"),
    )
    .unwrap();
    let denied = cmd().arg("run").arg(&src).output().unwrap();
    assert_eq!(denied.status.code(), Some(1));
    assert!(denied.stdout.is_empty());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("SEC-006"));
    assert_eq!(fs::read(&exe).unwrap(), hashes[1].1);
    assert_eq!(
        Command::new(&exe).output().unwrap().status.code(),
        Some(125)
    );
    drop(reserve);
    let mut child = Command::new(&exe).spawn().unwrap();
    for _ in 0..2 {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut peer = loop {
            if let Some(s) = child.try_wait().unwrap() {
                panic!("server exited early: {s:?}");
            }
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                break s;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut r = Vec::new();
        peer.read_to_end(&mut r).unwrap();
        assert_eq!(r,b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 11\r\nConnection: close\r\n\r\n<p>both</p>");
    }
    assert!(child.wait().unwrap().success());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[test]
fn site_cli_manifest_snapshot_reproducibility_all_inputs_and_stale_report() {
    use std::{
        io::{Read, Write},
        net::TcpStream,
        os::unix::fs::symlink,
        thread,
        time::{Duration, Instant},
    };
    let _network_guard = NETWORK_FIXTURE.lock().unwrap_or_else(|e| e.into_inner());
    let d = Dir::new();
    let reserve = reserve_test_port();
    let port = reserve.local_addr().unwrap().port();
    let src = d.0.join("server.xeo");
    let manifest = d.0.join("xeo.toml");
    let raw = format!("[security]\ndefault=\"deny\"\n[network.inbound]\ntcp=[{port}]");
    fs::write(&manifest, &raw).unwrap();
    let m = xeo_compiler::manifest::Manifest::parse(&raw).unwrap();
    let source=format!("import std.web fn main(){{web.serveSite({port},3,\"home.html\",\"site.css\",\"script.js\")}}");
    fs::write(&src, &source).unwrap();
    let assets = [
        (
            "home.html",
            "/",
            "text/html; charset=utf-8",
            "<p>hello 🌊</p>\0\n",
        ),
        (
            "site.css",
            "/site.css",
            "text/css; charset=utf-8",
            "body{color:teal}\n",
        ),
        (
            "script.js",
            "/script.js",
            "text/javascript; charset=utf-8",
            "console.log('hello');\n",
        ),
    ];
    let check_bad = || {
        let out = cmd().arg("check").arg(&src).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    };
    check_bad();
    for (name, _, _, body) in assets {
        fs::write(d.0.join(name), body).unwrap();
    }
    // Every asset independently uses the same strict bounded sibling loader.
    for (name, _, _, body) in assets {
        let file = d.0.join(name);
        for data in [vec![], vec![0xff], vec![b'x'; 16385]] {
            fs::write(&file, data).unwrap();
            check_bad();
        }
        fs::remove_file(&file).unwrap();
        let external = d.0.join("external");
        fs::write(&external, body).unwrap();
        symlink(&external, &file).unwrap();
        check_bad();
        fs::remove_file(&file).unwrap();
        fs::hard_link(&external, &file).unwrap();
        check_bad();
        fs::remove_file(&file).unwrap();
        fs::remove_file(&external).unwrap();
        fs::create_dir(&file).unwrap();
        check_bad();
        fs::remove_dir(&file).unwrap();
        assert!(Command::new("mkfifo")
            .arg(&file)
            .status()
            .unwrap()
            .success());
        check_bad();
        fs::remove_file(&file).unwrap();
        fs::write(&file, body).unwrap();
        let output = cmd()
            .arg("build")
            .arg(&src)
            .arg("-o")
            .arg(&file)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("must not overwrite embedded static asset"));
        assert_eq!(fs::read(&file).unwrap(), body.as_bytes());
    }
    assert!(cmd()
        .arg("check")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert!(Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let exe = d.0.join("build/server");
    let sitefile = d.0.join("build/server.assets.json");
    let provenance = d.0.join("build/server.provenance.json");
    let security = d.0.join("build/server.security.json");
    let first = fs::read(&exe).unwrap();
    let first_report = fs::read_to_string(&sitefile).unwrap();
    let first_sha = hash(&exe);
    assert_eq!(field(&first_report, "executable_sha256"), first_sha);
    let mut canonical = String::from("xeo-site-assets-v1\n");
    for (name, route, mime, body) in assets {
        let sha = hash(&d.0.join(name));
        canonical.push_str(&format!("{route}\t{name}\t{}\t{mime}\t{sha}\n", body.len()));
        let marker = format!("XEO_EMBEDDED_ASSET_V1\0{name}\0{}\0{sha}\0", body.len());
        assert!(first.windows(marker.len()).any(|w| w == marker.as_bytes()));
        assert!(first_report.contains(&format!("{{\"route\": \"{route}\", \"name\": \"{name}\", \"bytes\": {}, \"mime\": \"{mime}\", \"sha256\": \"{sha}\"}}",body.len())));
    }
    let path = d.0.join("canonical");
    fs::write(&path, &canonical).unwrap();
    let sha = hash(&path);
    assert_eq!(field(&first_report, "manifest_sha256"), sha);
    let marker = format!("XEO_EMBEDDED_SITE_V1\0{canonical}\0{sha}\0");
    assert!(first.windows(marker.len()).any(|w| w == marker.as_bytes()));
    assert_eq!(
        field(
            &fs::read_to_string(&provenance).unwrap(),
            "embedded_site_manifest_sha256"
        ),
        sha
    );
    let policy = m.canonical_policy_with_site(port, 3);
    fs::write(&path, &policy).unwrap();
    let psha = hash(&path);
    let sec = fs::read_to_string(&security).unwrap();
    assert_eq!(field(&sec, "profile"), "loopback-http-site-sequential");
    assert_eq!(field(&sec, "effective_manifest_sha256"), psha);
    assert!(sec.contains("\"filesystem_read\": []"));
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&exe).unwrap(), first);
    assert_eq!(fs::read_to_string(&sitefile).unwrap(), first_report);
    let copy = d.0.join("old-executable");
    fs::copy(&exe, &copy).unwrap();
    fs::write(d.0.join("site.css"), "changed css").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_ne!(fs::read(&exe).unwrap(), first);
    let changed = fs::read_to_string(&sitefile).unwrap();
    assert_ne!(field(&changed, "manifest_sha256"), sha);
    assert_eq!(
        field(
            &fs::read_to_string(&security).unwrap(),
            "effective_manifest_sha256"
        ),
        psha
    );
    // Replacing the executable with a different profile does not silently
    // delete user files; the previous optional report remains invalid because
    // its executable SHA no longer matches the replaced binary.
    fs::write(&src, "fn main(){}").unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read_to_string(&sitefile).unwrap(), changed);
    assert_ne!(hash(&exe), field(&changed, "executable_sha256"));
    assert!(Command::new(&exe).output().unwrap().status.success());
    for (name, _, _, _) in assets {
        fs::remove_file(d.0.join(name)).unwrap();
    }
    fs::write(&src, &source).unwrap();
    let before = fs::read(&exe).unwrap();
    let failed = cmd().arg("run").arg(&src).output().unwrap();
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stderr).contains("ASSET-001"));
    assert!(failed.stdout.is_empty());
    assert_eq!(fs::read(&exe).unwrap(), before);
    drop(reserve);
    // Old executable contains all three immutable snapshots despite deleted inputs.
    let mut child = Command::new(&copy).spawn().unwrap();
    for (_, route, mime, body) in assets {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut peer = loop {
            if let Some(s) = child.try_wait().unwrap() {
                panic!("server exited early: {s:?}");
            }
            if let Ok(s) = TcpStream::connect(("127.0.0.1", port)) {
                break s;
            }
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        };
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        peer.write_all(format!("GET {route} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .unwrap();
        let mut r = Vec::new();
        peer.read_to_end(&mut r).unwrap();
        assert_eq!(r,format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes());
    }
    assert!(child.wait().unwrap().success());
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
}

#[test]
fn finite_postcondition_cli_enforces_all_entrypoints_and_binds_exact_proof_evidence() {
    let d = Dir::new();
    let src = d.0.join("verified.xeo");
    let good="import std.io fn identity(x:UInt8)->UInt8 ensures result == x {return x} fn main(){io.println(identity(UInt8(255)))}";
    fs::write(&src, good).unwrap();
    for entry in ["check", "verify"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("256 valuations"));
    }
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let exe = d.0.join("build/verified");
    let report = d.0.join("build/verified.verification.json");
    let provenance = d.0.join("build/verified.provenance.json");
    let first = fs::read(&exe).unwrap();
    let first_report = fs::read_to_string(&report).unwrap();
    let first_hash = hash(&exe);
    let source_hash = hash(&src);
    assert_eq!(field(&first_report, "executable_sha256"), first_hash);
    assert_eq!(field(&first_report, "source_sha256"), source_hash);
    assert_eq!(
        field(&first_report, "formal_verification"),
        "finite_exhaustive_typed_ir"
    );
    assert!(first_report.contains("\"obligation_count\": 1"));
    assert!(first_report.contains("\"total_valuations\": 256"));
    assert!(first_report.contains("\"total_evaluated_nodes\": 1024"));
    let canonical=format!("xeo-finite-model-v1\nsource.sha256={source_hash}\nmodel=checked-typed-ir\nidentity\tx:UInt8\tUInt8\t256\t4\t1024\n");
    let canonical_file = d.0.join("proof.effective");
    fs::write(&canonical_file, &canonical).unwrap();
    let proof_sha = hash(&canonical_file);
    assert_eq!(field(&first_report, "proof_evidence_sha256"), proof_sha);
    assert_eq!(
        field(
            &fs::read_to_string(&provenance).unwrap(),
            "finite_proof_evidence_sha256"
        ),
        proof_sha
    );
    let marker = format!("XEO_FINITE_PROOF_V1\0{canonical}\0{proof_sha}\0");
    assert!(first.windows(marker.len()).any(|w| w == marker.as_bytes()));
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&exe).unwrap(), first);
    assert_eq!(fs::read_to_string(&report).unwrap(), first_report);
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"255\n");
    // Changing only the proved contract changes the source-bound read-only
    // evidence and ELF even though the native function body is identical.
    let other = good.replace("result == x", "result >= 0");
    fs::write(&src, &other).unwrap();
    assert!(Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let changed = fs::read(&exe).unwrap();
    let changed_report = fs::read_to_string(&report).unwrap();
    assert_ne!(changed, first);
    assert_ne!(field(&changed_report, "proof_evidence_sha256"), proof_sha);
    let false_src = good.replace("result == x", "result != 255");
    fs::write(&src, &false_src).unwrap();
    for entry in ["check", "verify", "build", "run"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{entry}");
        assert!(out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("VERIFY-002") && err.contains("x=255") && err.contains("result=255"),
            "{entry}: {err}"
        );
    }
    let failed = Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stderr).contains("VERIFY-002"));
    assert_eq!(fs::read(&exe).unwrap(), changed);
    assert_eq!(fs::read_to_string(&report).unwrap(), changed_report);
    fs::write(&src, "fn main(){}").unwrap();
    let out = cmd().arg("verify").arg(&src).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no finite ensures obligations"));
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let r = fs::read_to_string(&report).unwrap();
    assert_eq!(field(&r, "formal_verification"), "unsupported");
    assert!(!r.contains("proof_evidence_sha256"));
    assert!(!fs::read(&exe)
        .unwrap()
        .windows(b"XEO_FINITE_PROOF_V1".len())
        .any(|w| w == b"XEO_FINITE_PROOF_V1"));
}

#[test]
fn finite_requires_cli_v2_evidence_and_fatal_gate_vs_compile_failure() {
    let d = Dir::new();
    let src = d.0.join("conditional.xeo");
    let good="import std.io fn inc(x:UInt8)->UInt8 requires x<255 ensures result>x{return x+1} fn plain(x:Bool)->Bool ensures result==x{return x} fn main(){io.println(inc(UInt8(254)))}";
    fs::write(&src, good).unwrap();
    for entry in ["verify", "check"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("255 admitted, 1 excluded")
                && stdout.contains("mandatory native precondition gate")
        );
    }
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let exe = d.0.join("build/conditional");
    let report = d.0.join("build/conditional.verification.json");
    let provenance = d.0.join("build/conditional.provenance.json");
    let bytes = fs::read(&exe).unwrap();
    let r = fs::read_to_string(&report).unwrap();
    let source_hash = hash(&src);
    assert_eq!(field(&r, "source_sha256"), source_hash);
    assert_eq!(field(&r, "executable_sha256"), hash(&exe));
    assert!(
        r.contains("\"total_valuations\": 258")
            && r.contains("\"total_admitted\": 257")
            && r.contains("\"total_excluded\": 1")
            && r.contains("\"precondition_failure_exit\": 78")
            && r.contains("\"total_requires_evaluated_nodes\": 768")
            && r.contains("\"total_evaluated_nodes\": 2306")
    );
    let canonical=format!("xeo-finite-model-v2\nsource.sha256={source_hash}\nmodel=checked-typed-ir\ninc\tx:UInt8\tUInt8\ttrue\t256\t255\t1\t768\t9\t2298\nplain\tx:Bool\tBool\tfalse\t2\t2\t0\t0\t4\t8\n");
    let path = d.0.join("canonical");
    fs::write(&path, &canonical).unwrap();
    let sha = hash(&path);
    assert_eq!(field(&r, "proof_evidence_sha256"), sha);
    assert_eq!(
        field(
            &fs::read_to_string(&provenance).unwrap(),
            "finite_proof_evidence_sha256"
        ),
        sha
    );
    let marker = format!("XEO_FINITE_PROOF_V2\0{canonical}\0{sha}\0");
    assert!(bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&exe).unwrap(), bytes);
    assert_eq!(fs::read_to_string(&report).unwrap(), r);
    let out = cmd().arg("run").arg(&src).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"255\n");
    // A well-proved conditional contract permits compilation even if an
    // unverified caller passes excluded data, but actual callee gate rejects.
    let excluded = good.replace("UInt8(254)", "UInt8(255)");
    fs::write(&src, &excluded).unwrap();
    assert!(cmd()
        .arg("verify")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let out = cmd().arg("run").arg(&src).output().unwrap();
    assert_eq!(out.status.code(), Some(78));
    assert!(out.stdout.is_empty());
    let last = fs::read(&exe).unwrap();
    let report_last = fs::read_to_string(&report).unwrap();
    let invalid = good.replace("x<255", "x<=255");
    fs::write(&src, &invalid).unwrap();
    for entry in ["check", "verify", "build", "run"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("VERIFY-002") && err.contains("x=255") && err.contains("body traps"));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("VERIFY-002"));
    assert_eq!(fs::read(&exe).unwrap(), last);
    assert_eq!(fs::read_to_string(&report).unwrap(), report_last);
}

#[test]
fn schema_cli_generates_bound_deterministic_offline_artifacts_and_no_executable() {
    let d = Dir::new();
    let src = d.0.join("models.xeo");
    let text="import std.db type CustomerId=distinct UUID @table(\"customers\") model Customer{@primary id:CustomerId @unique email:String} @table(\"payments\") model Payment{@primary id:UInt64 @references(Customer.id) @index customer_id:CustomerId amount:UInt64 memo:Optional<String>}";
    fs::write(&src, text).unwrap();
    let check = cmd().arg("check").arg(&src).output().unwrap();
    assert!(check.status.success());
    assert!(String::from_utf8_lossy(&check.stdout).contains("2 PostgreSQL model(s)"));
    assert!(!d.0.join("build").exists());
    assert!(cmd()
        .args(["db", "generate"])
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let ddl = d.0.join("build/models.schema.sql");
    let schema = d.0.join("build/models.schema.json");
    let report = d.0.join("build/models.database.json");
    let executable = d.0.join("build/models");
    assert!(!executable.exists());
    let sql = fs::read(&ddl).unwrap();
    let snapshot = fs::read(&schema).unwrap();
    let original_report = fs::read_to_string(&report).unwrap();
    assert_eq!(field(&original_report, "ddl_sha256"), hash(&ddl));
    assert_eq!(field(&original_report, "schema_sha256"), hash(&schema));
    assert_eq!(field(&original_report, "source_sha256"), hash(&src));
    assert!(
        original_report.contains("\"database_execution_authorized\": false")
            && original_report.contains("\"database_connected\": false")
            && original_report.contains("\"migration_applied\": false")
    );
    assert!(cmd()
        .args(["db", "generate"])
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    assert_eq!(fs::read(&schema).unwrap(), snapshot);
    assert_eq!(fs::read_to_string(&report).unwrap(), original_report);
    fs::write(&src, format!("// comment only\n{text}")).unwrap();
    assert!(cmd()
        .args(["db", "generate"])
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    assert_eq!(fs::read(&schema).unwrap(), snapshot);
    assert_ne!(fs::read_to_string(&report).unwrap(), original_report);
    let last_report = fs::read_to_string(&report).unwrap();
    fs::write(
        &src,
        text.replace("customer_id:CustomerId", "customer_id:UUID"),
    )
    .unwrap();
    let failed = cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stderr).contains("DB-005"));
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    assert_eq!(fs::read(&schema).unwrap(), snapshot);
    assert_eq!(fs::read_to_string(&report).unwrap(), last_report);
    fs::write(&src, text).unwrap();
    for entry in ["build", "run", "verify"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains("DB-001"));
    }
    let out = Command::new(env!("CARGO_BIN_EXE_xeoc"))
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!executable.exists());
    // No stale binary invocation: a native executable at the same stem is
    // not executed when the source becomes an offline schema unit.
    fs::write(&src, GOOD).unwrap();
    assert!(cmd()
        .arg("build")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    let old = fs::read(&executable).unwrap();
    assert!(!cmd()
        .args(["db", "generate"])
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    fs::write(&src, text).unwrap();
    let out = cmd().arg("run").arg(&src).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(fs::read(&executable).unwrap(), old);
    for args in [
        vec!["db", "migrate"],
        vec!["db", "execute"],
        vec!["db-generate"],
    ] {
        assert!(!cmd()
            .args(args)
            .arg(&src)
            .output()
            .unwrap()
            .status
            .success());
    }
}
#[test]
fn schema_cli_refuses_unsafe_paths_incomplete_or_tampered_artifact_sets() {
    use std::os::unix::fs::symlink;
    let d = Dir::new();
    let src = d.0.join("models.xeo");
    let external = d.0.join("external");
    fs::create_dir(&external).unwrap();
    let text = "import std.db @table(\"things\") model Thing{@primary id:UInt8}";
    fs::write(&src, text).unwrap();
    let generate = || cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    let bad = || {
        let o = generate();
        assert_eq!(o.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("DB-006"),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    let build = d.0.join("build");
    symlink(&external, &build).unwrap();
    bad();
    assert_eq!(fs::read_dir(&external).unwrap().count(), 0);
    fs::remove_file(&build).unwrap();
    fs::create_dir(&build).unwrap();
    let ddl = build.join("models.schema.sql");
    let schema = build.join("models.schema.json");
    let report = build.join("models.database.json");
    fs::write(&ddl, "user SQL").unwrap();
    bad();
    assert_eq!(fs::read_to_string(&ddl).unwrap(), "user SQL");
    fs::remove_file(&ddl).unwrap();
    assert!(generate().status.success());
    let valid_ddl = fs::read(&ddl).unwrap();
    let valid_schema = fs::read(&schema).unwrap();
    let valid_report = fs::read_to_string(&report).unwrap();
    fs::write(&ddl, "tampered").unwrap();
    bad();
    assert_eq!(fs::read_to_string(&ddl).unwrap(), "tampered");
    fs::write(&ddl, &valid_ddl).unwrap();
    fs::write(
        &report,
        valid_report.replace(
            "\"ddl_sha256\":",
            "\"ddl_sha256\": \"conflicting\",\n  \"ddl_sha256\":",
        ),
    )
    .unwrap();
    bad();
    fs::write(&report, &valid_report).unwrap();
    fs::remove_file(&schema).unwrap();
    let outside = external.join("snapshot");
    fs::write(&outside, &valid_schema).unwrap();
    symlink(&outside, &schema).unwrap();
    bad();
    assert_eq!(fs::read(&outside).unwrap(), valid_schema);
    fs::remove_file(&schema).unwrap();
    fs::hard_link(&outside, &schema).unwrap();
    bad();
    fs::remove_file(&schema).unwrap();
    fs::write(&schema, &valid_schema).unwrap();
    assert!(generate().status.success());
    let alias = d.0.join("alias.xeo");
    symlink(&src, &alias).unwrap();
    let o = cmd().args(["db", "generate"]).arg(&alias).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("SEC-004"));
    let manifest = d.0.join("xeo.toml");
    fs::write(
        &manifest,
        "[security]\ndefault=\"deny\"\n[database.primary]\ndriver=\"postgres\"",
    )
    .unwrap();
    let out = generate();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("SEC-004"));
    fs::write(&manifest, "[security]\ndefault=\"deny\"").unwrap();
    assert!(generate().status.success());
    let r = fs::read_to_string(&report).unwrap();
    assert_eq!(field(&r, "manifest_source_sha256"), hash(&manifest));
    assert!(r.contains("\"database_execution_authorized\": false"));
}

#[test]
fn query_schema_cli_preserves_v1_and_rejects_invalid_queries_before_output() {
    let d = Dir::new();
    let src = d.0.join("queries.xeo");
    let base = r#"import std.db type Identity=distinct UUID @table("records") model Record { @primary id:Identity name:String note:Optional<String> }"#;
    let query = "query find(key:Identity){SELECT note, name FROM Record WHERE id = :key}";
    let generate = || cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    fs::write(&src, base).unwrap();
    assert!(generate().status.success());
    let schema = d.0.join("build/queries.schema.json");
    let ddl = d.0.join("build/queries.schema.sql");
    let report = d.0.join("build/queries.database.json");
    let v1 = fs::read(&schema).unwrap();
    let sql = fs::read(&ddl).unwrap();
    fs::write(&src, format!("{base} {query}")).unwrap();
    assert!(cmd()
        .arg("check")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert!(generate().status.success());
    let v2 = fs::read(&schema).unwrap();
    let evidence = fs::read_to_string(&report).unwrap();
    assert_ne!(v1, v2);
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    assert_eq!(field(&evidence, "schema_sha256"), hash(&schema));
    assert!(String::from_utf8_lossy(&v2).contains("xeo-postgresql-schema-v2"));
    assert!(String::from_utf8_lossy(&v2).contains("\"read_only_transaction_required\": true"));
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v2);
    fs::write(
        &src,
        format!("{base} query bad(key:UUID){{SELECT id FROM Record WHERE id = :key}}"),
    )
    .unwrap();
    assert!(!generate().status.success());
    assert!(!cmd()
        .arg("check")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(fs::read(&schema).unwrap(), v2);
    assert_eq!(fs::read_to_string(&report).unwrap(), evidence);
    fs::write(&src, format!("{base} {query}")).unwrap();
    for sub in ["build", "run", "verify"] {
        assert!(!cmd().arg(sub).arg(&src).output().unwrap().status.success());
    }
    assert!(!d.0.join("build/queries").exists());
    fs::write(&src, base).unwrap();
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v1);
    assert_eq!(fs::read(&ddl).unwrap(), sql);
}

#[test]
fn insert_schema_artifact_v3_transition_and_invalid_source_no_overwrite() {
    let d = Dir::new();
    let src = d.0.join("writes.xeo");
    let base = "import std.db @table(\"rows\") model Row{@primary id:Int note:Optional<String>}";
    let query = "query get(p:Int){SELECT id FROM Row WHERE id=:p}";
    let insert = "insert add(p:Int){INSERT INTO Row (id) VALUES (:p)}";
    let generate = || cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    let schema = d.0.join("build/writes.schema.json");
    let ddl = d.0.join("build/writes.schema.sql");
    let report = d.0.join("build/writes.database.json");
    fs::write(&src, base).unwrap();
    assert!(generate().status.success());
    let v1 = fs::read(&schema).unwrap();
    let sql = fs::read(&ddl).unwrap();
    fs::write(&src, format!("{base} {query}")).unwrap();
    assert!(generate().status.success());
    let v2 = fs::read(&schema).unwrap();
    assert_ne!(v1, v2);
    fs::write(&src, format!("{base} {query} {insert}")).unwrap();
    assert!(generate().status.success());
    let v3 = fs::read(&schema).unwrap();
    assert!(String::from_utf8_lossy(&v3).contains("xeo-postgresql-schema-v3"));
    let evidence = fs::read_to_string(&report).unwrap();
    assert_eq!(field(&evidence, "schema_sha256"), hash(&schema));
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    fs::write(
        &src,
        format!("{base} insert wrong(p:Int){{INSERT INTO Row (id,note) VALUES (:p,:p)}}"),
    )
    .unwrap();
    assert!(!generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v3);
    assert_eq!(fs::read_to_string(&report).unwrap(), evidence);
    fs::write(&src, format!("{base} {query}")).unwrap();
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v2);
    fs::write(&src, base).unwrap();
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v1);
    assert_eq!(fs::read(&ddl).unwrap(), sql);
}

#[test]
fn lookup_schema_artifact_v4_transition() {
    let d = Dir::new();
    let src = d.0.join("mixed.xeo");
    let base = "import std.db @table(\"rows\") model Row{@primary id:Int value:UInt8}";
    let lookup = "lookup get(p:Int){SELECT value FROM Row WHERE id=:p}";
    let generate = || cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    let schema = d.0.join("build/mixed.schema.json");
    let ddl = d.0.join("build/mixed.schema.sql");
    let report = d.0.join("build/mixed.database.json");
    fs::write(&src, base).unwrap();
    assert!(generate().status.success());
    let v1 = fs::read(&schema).unwrap();
    let sql = fs::read(&ddl).unwrap();
    fs::write(&src, format!("{base} {lookup}")).unwrap();
    assert!(generate().status.success());
    let v4 = fs::read(&schema).unwrap();
    let evidence = fs::read_to_string(&report).unwrap();
    assert!(String::from_utf8_lossy(&v4).contains("xeo-postgresql-schema-v4"));
    assert_eq!(field(&evidence, "schema_sha256"), hash(&schema));
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    fs::write(
        &src,
        format!("{base} lookup wrong(p:Int){{SELECT id,value FROM Row WHERE id=:p}}"),
    )
    .unwrap();
    assert!(!generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v4);
    assert_eq!(fs::read_to_string(&report).unwrap(), evidence);
    fs::write(&src, base).unwrap();
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v1);
}

#[test]
fn tenant_schema_v5_artifacts_transition_and_fail_closed() {
    let d = Dir::new();
    let src = d.0.join("tenant.xeo");
    let source = include_str!("../../examples/postgresql_tenant_schema/billing.xeo");
    let global = source
        .replace("@tenantScoped ", "")
        .replace("@tenantKey ", "");
    let generate = || cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    let schema = d.0.join("build/tenant.schema.json");
    let ddl = d.0.join("build/tenant.schema.sql");
    let report = d.0.join("build/tenant.database.json");
    fs::write(&src, &global).unwrap();
    assert!(generate().status.success());
    let v1 = fs::read(&schema).unwrap();
    let sql1 = fs::read(&ddl).unwrap();
    fs::write(&src, source).unwrap();
    assert!(generate().status.success());
    let v5 = fs::read(&schema).unwrap();
    let sql5 = fs::read(&ddl).unwrap();
    let evidence = fs::read_to_string(&report).unwrap();
    assert!(String::from_utf8_lossy(&v5).contains("xeo-postgresql-schema-v5"));
    assert_ne!(v1, v5);
    assert_ne!(sql1, sql5);
    assert_eq!(field(&evidence, "schema_sha256"), hash(&schema));
    assert_eq!(field(&evidence, "ddl_sha256"), hash(&ddl));
    assert!(cmd()
        .arg("check")
        .arg(&src)
        .output()
        .unwrap()
        .status
        .success());
    for command in ["build", "run", "verify"] {
        assert!(!cmd()
            .arg(command)
            .arg(&src)
            .output()
            .unwrap()
            .status
            .success())
    }
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v5);
    assert_eq!(fs::read(&ddl).unwrap(), sql5);
    fs::write(&src, source.replace("@tenantKey tenant_id", "tenant_id")).unwrap();
    assert!(!generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v5);
    assert_eq!(fs::read_to_string(&report).unwrap(), evidence);
    fs::write(&src, &global).unwrap();
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v1);
    assert_eq!(fs::read(&ddl).unwrap(), sql1);
}

#[test]
fn tenant_runtime_schema_v6_preserves_v5_ddl_and_replacement() {
    let d = Dir::new();
    let src = d.0.join("tenant.xeo");
    let v5source = include_str!("../../examples/postgresql_tenant_schema/billing.xeo");
    let v6source = include_str!("../../examples/postgresql_tenant_runtime/billing.xeo");
    let generate = || cmd().args(["db", "generate"]).arg(&src).output().unwrap();
    let schema = d.0.join("build/tenant.schema.json");
    let ddl = d.0.join("build/tenant.schema.sql");
    let report = d.0.join("build/tenant.database.json");
    fs::write(&src, v5source).unwrap();
    assert!(generate().status.success());
    let v5 = fs::read(&schema).unwrap();
    let sql = fs::read(&ddl).unwrap();
    fs::write(&src, v6source).unwrap();
    assert!(generate().status.success());
    let v6 = fs::read(&schema).unwrap();
    let evidence = fs::read_to_string(&report).unwrap();
    assert!(String::from_utf8_lossy(&v6).contains("xeo-postgresql-schema-v6"));
    assert_eq!(fs::read(&ddl).unwrap(), sql);
    assert_eq!(field(&evidence, "schema_sha256"), hash(&schema));
    assert_eq!(field(&evidence, "ddl_sha256"), hash(&ddl));
    fs::write(
        &src,
        v6source.replace("WHERE tenant_id=:tenant AND id=:id", "WHERE id=:id"),
    )
    .unwrap();
    assert!(!generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v6);
    assert_eq!(fs::read_to_string(&report).unwrap(), evidence);
    fs::write(&src, v5source).unwrap();
    assert!(generate().status.success());
    assert_eq!(fs::read(&schema).unwrap(), v5);
    assert_eq!(fs::read(&ddl).unwrap(), sql);
}

#[test]
fn affine_contract_cli_evidence_and_real_callee_gate() {
    let d = Dir::new();
    let src = d.0.join("wide.xeo");
    let good="import std.io fn double(x:UInt64)->UInt64 requires x<=9223372036854775807 ensures result==x+x{return x+x} fn main(){io.println(double(UInt64(9223372036854775807)))}";
    fs::write(&src, good).unwrap();
    for entry in ["check", "verify", "build"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let exe = d.0.join("build/wide");
    let report = d.0.join("build/wide.verification.json");
    let evidence = fs::read_to_string(&report).unwrap();
    assert!(evidence.contains(r#""formal_verification":"affine_interval_typed_ir""#));
    assert!(evidence.contains(r#""cardinality":"9223372036854775808""#));
    assert!(evidence.contains(r#""result_max":"18446744073709551614""#));
    let binary = fs::read(&exe).unwrap();
    assert!(binary
        .windows(b"XEO_CHECKED_CONTRACTS_V3\0".len())
        .any(|w| w == b"XEO_CHECKED_CONTRACTS_V3\0"));
    let out = Command::new(&exe).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"18446744073709551614\n");
    let excluded = good.replace("UInt64(9223372036854775807)", "UInt64(9223372036854775808)");
    fs::write(&src, excluded).unwrap();
    let out = cmd().arg("run").arg(&src).output().unwrap();
    assert_eq!(out.status.code(), Some(78));
    assert!(out.stdout.is_empty());
    let before = fs::read(&exe).unwrap();
    let before_report = fs::read(&report).unwrap();
    fs::write(
        &src,
        good.replace("x<=9223372036854775807", "x<=9223372036854775808"),
    )
    .unwrap();
    for entry in ["check", "verify", "build", "run"] {
        let out = cmd().arg(entry).arg(&src).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("VERIFY-002"));
    }
    assert_eq!(fs::read(&exe).unwrap(), before);
    assert_eq!(fs::read(&report).unwrap(), before_report);
}

#[test]
fn offline_verified_plan_source_bound_evidence_without_libpq() {
    let d = Dir::new();
    let src = d.0.join("verified-db.xeo");
    let text = include_str!("../../examples/postgresql_native_verified/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    let source_hash = hash(&src);
    assert!(out.contains(&format!("Source SHA-256: {source_hash}")));
    let canonical = &out[out.find("xeo-db-calculation-proofs-v1\n").unwrap()..];
    assert!(canonical.contains(&format!("source.sha256={source_hash}")));
    let temp = d.0.join("proof");
    fs::write(&temp, canonical).unwrap();
    assert!(out.contains(&format!("Proof evidence SHA-256: {}", hash(&temp))));
    assert!(!d.0.join("build").exists());
    fs::write(
        &src,
        text.replace("ensures result==cents+cents", "ensures result==cents"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn verified_pair_offline_exact_independent_box() {
    let d = Dir::new();
    let src = d.0.join("pair.xeo");
    let text = include_str!("../../examples/postgresql_native_verified_pair/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("affine\tsum\tfirst:UInt64,second:UInt64\tUInt64\ttrue\t0:9223372036854775807:9223372036854775808,0:9223372036854775807:9223372036854775808\t0:18446744073709551614"));
    let before = out.clone();
    fs::write(&src, text.replace("sum(first,second)", "sum(second,first)")).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_ne!(String::from_utf8(out.stdout).unwrap(), before);
}

#[test]
fn verified_version_offline_proof_and_dataflow() {
    let d = Dir::new();
    let src = d.0.join("verified-version.xeo");
    let text = include_str!("../../examples/postgresql_native_verified_version/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("affine\tdebit\tcents:UInt64\tUInt64\ttrue\t10:18446744073709551615:18446744073709551606\t0:18446744073709551605"));
    fs::write(
        &src,
        text.replace("),expected,total", "),expected,UInt64(32)"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("CAS SET binding"));
}

#[test]
fn strict_row_offline_provenance_source_binding() {
    let d = Dir::new();
    let src = d.0.join("row.xeo");
    let text = include_str!("../../examples/postgresql_native_verified_row/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("row-cas\t4\tinvoices\tid\tInvoiceId\tversion\t3\t1\tcents\t2\tcents"));
    fs::write(
        &src,
        text.replace(
            "obtain_version,InvoiceId(\"07070707-0707-0707-0707-070707070707\")",
            "obtain_version,InvoiceId(\"08080808-0808-0808-0808-080808080808\")",
        ),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("same table and exact canonical primary key")
    );
}

#[test]
fn conservation_offline_math_evidence_and_refusal() {
    let d = Dir::new();
    let src = d.0.join("conservation.xeo");
    let text = include_str!("../../examples/postgresql_native_verified_conservation/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("conservation\tinvoices\tcents\t6\t7\tdebit\tcredit\t1:-10\t1:10\t10:18446744073709551615\t0:18446744073709551605\t0:0"));
    fs::write(&src, text.replace("cents+10", "cents+9")).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("conservation proof failed"));
}

#[test]
fn checked_conservation_offline_binding_requirements() {
    let d = Dir::new();
    let src = d.0.join("checked.xeo");
    let text =
        include_str!("../../examples/postgresql_native_verified_conservation_checked/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("conservation-checked\t2\t3\t6\t3\t2\t8\t-10\t10:18446744073709551615"));
    assert!(out.contains("conservation-checked\t4\t5\t7\t3\t2\t9\t10\t0:18446744073709551605"));
    fs::write(
        &src,
        text.lines()
            .filter(|l| !l.contains("let savedB="))
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[cfg(feature = "libpq")]
#[test]
fn input_invalid_frame_rejected_before_ca_and_secret_access() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new();
    let src = d.0.join("input.xeo");
    fs::write(
        &src,
        include_str!("../../examples/postgresql_native_input/billing.xeo"),
    )
    .unwrap();
    let manifest=format!("[security]\ndefault=\"deny\"\n[database.input_plan]\nport=1\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_invoice\",\"insert:add_audit\"]\ninputs=[\"invoice:InvoiceId\",\"audit:AuditId\",\"amount:UInt64\",\"memo:String\",\"active:Bool\",\"installments:UInt8\",\"adjustment:Int16\"]\n","a".repeat(64));
    fs::write(d.0.join("xeo.toml"), manifest).unwrap();
    let data = d.0.join("input.values");
    let raw = b"xeo-db-inputs-v1\ninvoice\t6\nSECRET\n";
    fs::write(&data, raw).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o600)).unwrap();
    let out = cmd()
        .args(["db", "run"])
        .arg(&src)
        .arg("--ca")
        .arg(d.0.join("missing-ca"))
        .arg("--secret-file")
        .arg(d.0.join("missing-secret"))
        .arg("--inputs")
        .arg(&data)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid typed input value"), "{err}");
    assert!(!err.contains("SECRET") && !err.contains("credential or CA"));
    assert!(!fs::read_dir(&d.0).unwrap().flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with(".xeo-db-stage-")));
}

#[test]
fn verified_input_offline_proof_no_runtime_file_or_credentials() {
    let d = Dir::new();
    let src = d.0.join("input.xeo");
    let text = include_str!("../../examples/postgresql_native_input_verified/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let evidence = String::from_utf8(out.stdout).unwrap();
    assert!(evidence.contains("Proof evidence SHA-256: ") && evidence.contains("affine\tdouble\tx:UInt64\tUInt64\ttrue\t0:9223372036854775807:9223372036854775808\t0:18446744073709551614"));
    fs::write(
        &src,
        text.replace("ensures result == x+x", "ensures result == x"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn verified_pair_input_offline_proof_requires_no_input_file() {
    let d = Dir::new();
    let src = d.0.join("pair.xeo");
    let text = include_str!("../../examples/postgresql_native_input_verified_pair/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let evidence = String::from_utf8(out.stdout).unwrap();
    assert!(evidence.contains("affine\tsum\tx:UInt64,y:UInt64\tUInt64\ttrue\t0:9223372036854775807:9223372036854775808,0:9223372036854775807:9223372036854775808"));
}

#[test]
fn relational_affine_evidence_and_actual_native_gate() {
    let d = Dir::new();
    let src = d.0.join("relation.xeo");
    let text = include_str!("../../examples/relational_proof/verified.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd().arg("build").arg(&src).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = d.0.join("build/relation");
    let json = fs::read_to_string(d.0.join("build/relation.verification.json")).unwrap();
    assert!(json.contains(r#""formal_verification":"relational_affine_typed_ir""#));
    assert!(json.contains(r#""algorithm":"checked_affine_integer_order_polytope_v1""#));
    assert!(json.contains(
        r#""relation":{"greater_parameter":0,"lesser_parameter":1,"minimum_difference":"0"}"#
    ));
    assert!(json.contains(r#""vertices":[["1","1"],["18446744073709551615","1"],["18446744073709551615","18446744073709551615"]]"#));
    assert!(!json.contains("cardinality"));
    let binary = fs::read(&exe).unwrap();
    assert!(binary
        .windows(b"XEO_CHECKED_CONTRACTS_V4\0".len())
        .any(|w| w == b"XEO_CHECKED_CONTRACTS_V4\0"));
    assert_eq!(Command::new(&exe).output().unwrap().stdout, b"32\n");
    for (balance, amount, expected) in [
        (u64::MAX, 1, Some(u64::MAX - 1)),
        (u64::MAX, u64::MAX, Some(0)),
        (1, 1, Some(0)),
        (0, 1, None),
        (42, 0, None),
        (42, 43, None),
    ] {
        let changed = text
            .replace("UInt64(42)", &format!("UInt64({balance})"))
            .replace("UInt64(10)", &format!("UInt64({amount})"));
        fs::write(&src, changed).unwrap();
        let out = cmd().arg("run").arg(&src).output().unwrap();
        if let Some(want) = expected {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, format!("{want}\n").as_bytes());
        } else {
            assert_eq!(out.status.code(), Some(78));
            assert!(out.stdout.is_empty());
        }
    }
}

#[test]
fn relational_input_offline_evidence_is_distinct_and_bound_to_source() {
    let d = Dir::new();
    let src = d.0.join("relational.xeo");
    let text = include_str!("../../examples/postgresql_native_input_relational/billing.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof = String::from_utf8(out.stdout).unwrap();
    assert!(proof.contains("xeo-db-calculation-proofs-v2\nsource.sha256="));
    assert!(proof.contains("relational-affine\tdebit\tbalance:UInt64,amount:UInt64\tUInt64\ttrue\t0:18446744073709551615,1:18446744073709551615\t0:1:0"));
    assert!(!proof.contains("cardinality"));
    fs::write(
        &src,
        text.replace("input relational plan", "input verified pair plan"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
}

#[test]
fn relational_input_row_offline_proof_binds_structural_debit() {
    let d = Dir::new();
    let src = d.0.join("row.xeo");
    fs::write(
        &src,
        include_str!("../../examples/postgresql_native_input_relational_row/billing.xeo"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof = String::from_utf8(out.stdout).unwrap();
    assert!(proof.contains("xeo-db-calculation-proofs-v3\nsource.sha256="));
    assert!(proof.contains(
        "input-row-debit\tinvoices\tid\tInvoiceId\t0\t2\tcents\tversion\t2\t3\t4\t1\t3\t2\t5"
    ));
}

#[test]
fn sum_relational_affine_actual_guard_and_distinct_evidence() {
    let d = Dir::new();
    let src = d.0.join("sum.xeo");
    let text = include_str!("../../examples/sum_relational_proof/verified.xeo");
    fs::write(&src, text).unwrap();
    let out = cmd().arg("build").arg(&src).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = d.0.join("build/sum");
    let json = fs::read_to_string(d.0.join("build/sum.verification.json")).unwrap();
    assert!(json.contains(r#""formal_verification":"sum_relational_affine_typed_ir""#));
    assert!(json.contains(r#""algorithm":"checked_affine_integer_sum_polytope_v1""#));
    assert!(json.contains(r#""sum_relation":{"coefficient_x":"1","coefficient_y":"1","maximum_sum":"18446744073709551615"}"#));
    assert!(json.contains(
        r#""vertices":[["0","1"],["0","18446744073709551615"],["18446744073709551614","1"]]"#
    ));
    assert!(!json.contains("cardinality"));
    let binary = fs::read(&exe).unwrap();
    assert!(binary
        .windows(b"XEO_CHECKED_CONTRACTS_V5\0".len())
        .any(|w| w == b"XEO_CHECKED_CONTRACTS_V5\0"));
    assert_eq!(Command::new(&exe).output().unwrap().stdout, b"52\n");
    for (b, a, expected) in [
        (u64::MAX - 1, 1, Some(u64::MAX)),
        (0, u64::MAX, Some(u64::MAX)),
        (u64::MAX, 1, None),
        (42, 0, None),
        (u64::MAX - 1, 2, None),
    ] {
        fs::write(
            &src,
            text.replace("UInt64(42)", &format!("UInt64({b})"))
                .replace("UInt64(10)", &format!("UInt64({a})")),
        )
        .unwrap();
        let out = cmd().arg("run").arg(&src).output().unwrap();
        if let Some(want) = expected {
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, format!("{want}\n").as_bytes());
        } else {
            assert_eq!(out.status.code(), Some(78));
            assert!(out.stdout.is_empty());
        }
    }
}

#[test]
fn transfer_input_offline_exact_conservation_evidence() {
    let d = Dir::new();
    let src = d.0.join("transfer.xeo");
    fs::write(
        &src,
        include_str!("../../examples/postgresql_native_input_relational_transfer/billing.xeo"),
    )
    .unwrap();
    let out = cmd()
        .args(["db", "verify-plan"])
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof = String::from_utf8(out.stdout).unwrap();
    assert!(proof.contains("xeo-db-calculation-proofs-v4\nsource.sha256="));
    assert!(proof.contains("input-row-transfer-conservation\t0:0:0\t0"));
}

#[cfg(feature = "libpq")]
#[test]
fn transfer_input_alias_rejected_before_credential_access() {
    use std::os::unix::fs::PermissionsExt;
    let d = Dir::new();
    let src = d.0.join("transfer.xeo");
    fs::write(
        &src,
        include_str!("../../examples/postgresql_native_input_relational_transfer/billing.xeo"),
    )
    .unwrap();
    let manifest=format!("[security]\ndefault=\"deny\"\n[database.input_relational_transfer_plan]\nport=1\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_audit\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"update:revise_invoice\",\"update:revise_invoice\",\"lookup:obtain_invoice\",\"lookup:obtain_invoice\"]\ninputs=[\"from:InvoiceId\",\"to:InvoiceId\",\"audit:AuditId\",\"amount:UInt64\",\"message:String\"]\nnative_input=\"amount:UInt64\"\n","a".repeat(64));
    fs::write(d.0.join("xeo.toml"), manifest).unwrap();
    let data = d.0.join("input.values");
    let mut raw = b"xeo-db-inputs-v1\n".to_vec();
    for (n, v) in [
        ("from", "07070707-0707-0707-0707-070707070707"),
        ("to", "07070707-0707-0707-0707-070707070707"),
        ("audit", "0b0b0b0b-0b0b-0b0b-0b0b-0b0b0b0b0b0b"),
        ("amount", "10"),
        ("message", "private transfer"),
    ] {
        raw.extend_from_slice(format!("{n}\t{}\n{v}\n", v.len()).as_bytes());
    }
    fs::write(&data, raw).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o600)).unwrap();
    let out = cmd()
        .args(["db", "run"])
        .arg(&src)
        .arg("--ca")
        .arg(d.0.join("missing-ca"))
        .arg("--secret-file")
        .arg(d.0.join("missing-secret"))
        .arg("--inputs")
        .arg(&data)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("transfer input row keys must be distinct"),
        "{err}"
    );
    assert!(!err.contains("07070707") && !err.contains("private transfer"));
    assert!(!fs::read_dir(&d.0).unwrap().flatten().any(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with(".xeo-db-stage-")));
}
