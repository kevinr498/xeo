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
