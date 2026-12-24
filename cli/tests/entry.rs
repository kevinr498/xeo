#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static NEXT: AtomicUsize = AtomicUsize::new(0);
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
    use std::{
        io::Read,
        net::{TcpListener, TcpStream},
        thread,
        time::{Duration, Instant},
    };
    let d = Dir::new();
    let reserve = TcpListener::bind(("127.0.0.1", 0)).unwrap();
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
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
        time::{Duration, Instant},
    };
    let d = Dir::new();
    let reserve = TcpListener::bind(("127.0.0.1", 0)).unwrap();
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
