#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
const POLICY: &str = include_str!("../../examples/gateway_ipv4/policy.xgw");
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "xeo-gateway-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_xeo"))
}
fn plan_cmd(policy: &Path, out: &Path) -> Command {
    let mut c = cli();
    c.args(["gateway", "plan"])
        .arg(policy)
        .arg("--output")
        .arg(out);
    c
}
fn plan(policy: &Path, out: &Path) -> Output {
    plan_cmd(policy, out).output().unwrap()
}
fn check(policy: &Path) -> Output {
    cli()
        .args(["gateway", "check"])
        .arg(policy)
        .output()
        .unwrap()
}
fn sha(p: &Path) -> String {
    let o = Command::new("sha256sum").arg("--").arg(p).output().unwrap();
    assert!(o.status.success());
    String::from_utf8(o.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}
fn files(d: &Path) -> Vec<String> {
    let mut a = fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect::<Vec<_>>();
    a.sort();
    a
}
#[test]
fn exact_offline_report_hashes_and_canonical_artifacts() {
    let d = Temp::new();
    let src = d.0.join("input.xgw");
    fs::write(&src, POLICY).unwrap();
    let checked = check(&src);
    assert!(checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stdout).contains("offline only; no kernel actions"));
    let a = d.0.join("a");
    let b = d.0.join("b");
    for p in [&a, &b] {
        let o = plan(&src, p);
        assert!(o.status.success(), "{o:?}");
        assert!(String::from_utf8_lossy(&o.stdout)
            .contains("no kernel validation, application or host networking changes"));
        assert_eq!(files(p), vec!["canonical.policy", "plan.json", "rules.nft"]);
    }
    for name in files(&a) {
        assert_eq!(
            fs::read(a.join(&name)).unwrap(),
            fs::read(b.join(&name)).unwrap()
        );
    }
    let report = fs::read_to_string(a.join("plan.json")).unwrap();
    for (key, path) in [
        ("source_sha256", &src),
        ("canonical_policy_sha256", &a.join("canonical.policy")),
        ("nft_rules_sha256", &a.join("rules.nft")),
    ] {
        assert!(report.contains(&format!("\"{key}\": \"{}\"", sha(path))));
    }
    assert!(report.contains("\"required_conntrack_max\": 4096"));
    for key in [
        "conntrack_limit_enforced",
        "kernel_validated",
        "kernel_applied",
        "host_network_modified",
    ] {
        assert!(report.contains(&format!("\"{key}\": false")));
    }
    let (base, tail) = report.split_once(",\n  \"plan_sha256\": \"").unwrap();
    let h = tail.strip_suffix("\"\n}\n").unwrap();
    let raw_base = d.0.join("base.json");
    fs::write(&raw_base, format!("{base}\n}}\n")).unwrap();
    assert_eq!(h, sha(&raw_base));
    let rev = POLICY.lines().take(6).collect::<Vec<_>>().join("\n")
        + "\nallow udp 192.0.2.53/32 53-53\nallow tcp 198.51.100.0/24 443-443\n";
    fs::write(&src, rev).unwrap();
    let c = d.0.join("c");
    assert!(plan(&src, &c).status.success());
    for f in ["canonical.policy", "rules.nft"] {
        assert_eq!(fs::read(c.join(f)).unwrap(), fs::read(a.join(f)).unwrap());
    }
    assert_ne!(
        fs::read(c.join("plan.json")).unwrap(),
        fs::read(a.join("plan.json")).unwrap()
    );
}
#[test]
fn source_and_output_path_guards_preserve_existing_entries() {
    let d = Temp::new();
    let src = d.0.join("policy");
    fs::write(&src, POLICY).unwrap();
    let sym = d.0.join("sym");
    symlink(&src, &sym).unwrap();
    assert!(!check(&sym).status.success());
    let hard = d.0.join("hard");
    fs::hard_link(&src, &hard).unwrap();
    assert!(!check(&src).status.success());
    fs::remove_file(hard).unwrap();
    let large = d.0.join("large");
    fs::write(&large, "x".repeat(4097)).unwrap();
    assert!(!check(&large).status.success());
    let fifo = d.0.join("fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    assert!(!check(&fifo).status.success());
    let child = d.0.join("child");
    fs::create_dir(&child).unwrap();
    let child_sym = d.0.join("child-sym");
    symlink(&child, &child_sym).unwrap();
    let alias_policy = child.join("policy");
    fs::write(&alias_policy, POLICY).unwrap();
    assert!(!check(&child_sym.join("policy")).status.success());
    let existing = d.0.join("existing");
    fs::write(&existing, b"preserve").unwrap();
    assert!(!plan(&src, &existing).status.success());
    assert_eq!(fs::read(&existing).unwrap(), b"preserve");
    let old_dir = d.0.join("old-dir");
    fs::create_dir(&old_dir).unwrap();
    fs::write(old_dir.join("keep"), b"original").unwrap();
    assert!(!plan(&src, &old_dir).status.success());
    assert_eq!(files(&old_dir), vec!["keep"]);
    let target = d.0.join("not-created");
    let out_sym = d.0.join("out-sym");
    symlink(&target, &out_sym).unwrap();
    assert!(!plan(&src, &out_sym).status.success());
    assert!(!target.exists());
    assert!(!plan(&src, &child_sym.join("new")).status.success());
    assert!(!child.join("new").exists());
    assert!(!plan(&src, &child.join("../bypass")).status.success());
    assert!(!d.0.join("bypass").exists());
    assert!(!plan(&src, &d.0.join("missing/new")).status.success());
    fs::set_permissions(&child, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(!plan(&src, &child.join("untrusted")).status.success());
    assert!(!child.join("untrusted").exists());
    fs::set_permissions(&child, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!files(&d.0).iter().any(|f| f.starts_with(".xeo-gateway-")));
    assert_eq!(fs::read_to_string(&src).unwrap(), POLICY);
}
#[test]
fn atomic_no_replace_race_publishes_one_complete_directory() {
    let d = Temp::new();
    let src = d.0.join("policy");
    fs::write(&src, POLICY).unwrap();
    let out = d.0.join("shared");
    let mut a = plan_cmd(&src, &out).spawn().unwrap();
    let mut b = plan_cmd(&src, &out).spawn().unwrap();
    let a = a.wait().unwrap();
    let b = b.wait().unwrap();
    assert_ne!(a.success(), b.success());
    assert_eq!(
        files(&out),
        vec!["canonical.policy", "plan.json", "rules.nft"]
    );
    assert_eq!(files(&d.0), vec!["policy", "shared"]);
    let expected = d.0.join("expected");
    assert!(plan(&src, &expected).status.success());
    for name in files(&expected) {
        assert_eq!(
            fs::read(expected.join(&name)).unwrap(),
            fs::read(out.join(&name)).unwrap()
        );
    }
}
#[test]
fn offline_gateway_has_no_apply_command_or_network_program_invocation() {
    let d = Temp::new();
    let src = d.0.join("policy");
    fs::write(&src, POLICY).unwrap();
    let fake_bin = d.0.join("bin");
    fs::create_dir(&fake_bin).unwrap();
    let marker = d.0.join("invoked");
    for cmd in ["nft", "ip", "sysctl", "iptables"] {
        let fake = fake_bin.join(cmd);
        fs::write(
            &fake,
            format!("#!/bin/sh\ntouch '{}'\nexit 93\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut paths = vec![fake_bin.clone()];
    paths.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(paths).unwrap();
    assert!(plan_cmd(&src, &d.0.join("out"))
        .env("PATH", &path)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!cli()
        .args(["gateway", "apply"])
        .arg(&src)
        .env("PATH", &path)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!cli()
        .args(["gateway", "plan"])
        .arg(&src)
        .arg("--apply")
        .arg(d.0.join("bad"))
        .env("PATH", &path)
        .output()
        .unwrap()
        .status
        .success());
    assert!(!marker.exists());
    assert!(!d.0.join("bad").exists());
}
