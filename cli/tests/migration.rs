#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};
static N: AtomicUsize = AtomicUsize::new(0);
struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "xeo-migration-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn run(&self, cmd: &str) -> Output {
        Command::new(env!("CARGO_BIN_EXE_xeo"))
            .current_dir(&self.0)
            .args(["db", cmd, "old.xeo", "new.xeo"])
            .output()
            .unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
const OLD: &str = r#"import std.db @table("rows") model Row {@primary id:UInt8 name:String}"#;
fn fixture() -> Dir {
    let d = Dir::new();
    fs::write(d.0.join("old.xeo"), OLD).unwrap();
    fs::write(
        d.0.join("new.xeo"),
        OLD.replace("name:String", "name:String note:Optional<String>"),
    )
    .unwrap();
    d
}
#[test]
fn immutable_deterministic_migration_pair_and_blocked_no_sql() {
    let d = fixture();
    let diff = d.run("diff");
    assert!(diff.status.success());
    assert!(!d.0.join("build").exists());
    let planned = d.run("plan");
    assert!(planned.status.success(), "{:?}", planned);
    assert_eq!(diff.stdout, planned.stdout);
    let base = d.0.join("build");
    let files = fs::read_dir(&base)
        .unwrap()
        .map(|x| x.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(files.len(), 2);
    let sql = files
        .iter()
        .find(|p| p.extension().unwrap() == "sql")
        .unwrap();
    let report = files
        .iter()
        .find(|p| p.extension().unwrap() == "json")
        .unwrap();
    assert_eq!(fs::read(report).unwrap(), diff.stdout);
    assert_eq!(d.run("plan").stdout, diff.stdout);
    let prior = fs::read(sql).unwrap();
    fs::write(
        d.0.join("new.xeo"),
        OLD.replace("name:String", "name:UInt8 note:Optional<String>"),
    )
    .unwrap();
    let blocked = d.run("plan");
    assert!(!blocked.status.success());
    assert!(String::from_utf8(blocked.stdout)
        .unwrap()
        .contains("\"status\":\"blocked\""));
    assert_eq!(fs::read(sql).unwrap(), prior);
    assert_eq!(fs::read_dir(&base).unwrap().count(), 2);
    fs::write(d.0.join("new.xeo"), OLD).unwrap();
    assert!(d.run("plan").status.success());
    assert_eq!(fs::read_dir(&base).unwrap().count(), 2);
}
#[test]
fn reject_foreign_partial_symlink_and_hardlink_outputs() {
    use std::os::unix::fs::symlink;
    let d = fixture();
    let p = d.run("plan");
    assert!(p.status.success());
    let base = d.0.join("build");
    let sql = fs::read_dir(&base)
        .unwrap()
        .map(|x| x.unwrap().path())
        .find(|p| p.extension().unwrap() == "sql")
        .unwrap();
    let bytes = fs::read(&sql).unwrap();
    fs::write(&sql, "user file").unwrap();
    assert!(!d.run("plan").status.success());
    assert_eq!(fs::read_to_string(&sql).unwrap(), "user file");
    fs::write(&sql, &bytes).unwrap();
    fs::hard_link(&sql, d.0.join("linked")).unwrap();
    assert!(!d.run("plan").status.success());
    fs::remove_file(d.0.join("linked")).unwrap();
    fs::remove_file(&sql).unwrap();
    assert!(!d.run("plan").status.success());
    symlink(d.0.join("old.xeo"), &sql).unwrap();
    assert!(!d.run("plan").status.success());
    assert_eq!(fs::read_to_string(d.0.join("old.xeo")).unwrap(), OLD);
}
#[test]
fn strict_source_manifest_and_command_validation() {
    use std::os::unix::fs::symlink;
    let d = fixture();
    fs::remove_file(d.0.join("new.xeo")).unwrap();
    symlink(d.0.join("old.xeo"), d.0.join("new.xeo")).unwrap();
    assert!(!d.run("diff").status.success());
    fs::remove_file(d.0.join("new.xeo")).unwrap();
    fs::write(d.0.join("new.xeo"), OLD).unwrap();
    fs::write(d.0.join("xeo.toml"), "[database.unknown]\nx=1").unwrap();
    assert!(!d.run("plan").status.success());
    assert!(!d.0.join("build").exists());
    fs::remove_file(d.0.join("xeo.toml")).unwrap();
    fs::write(d.0.join("new.xeo"), "fn main(){}").unwrap();
    assert!(!d.run("diff").status.success());
    for cmd in ["migrate", "rollback", "status", "validate"] {
        assert!(!d.run(cmd).status.success());
    }
}
