//! Offline migration artifact publication. No database connector.
use super::{append_suffix, Stage};
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use xeo_compiler::db::{self, Schema};

struct Input {
    path: PathBuf,
    schema: Schema,
    source_hash: String,
    manifest_hash: Option<String>,
    schema_hash: String,
    ddl_hash: String,
}
fn hash(bytes: &[u8]) -> Result<String, String> {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let write = child
        .stdin
        .take()
        .ok_or("hash stdin unavailable")?
        .write_all(bytes);
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    write.map_err(|e| e.to_string())?;
    let h = std::str::from_utf8(&output.stdout)
        .map_err(|_| "invalid digest")?
        .split_whitespace()
        .next()
        .ok_or("missing digest")?;
    if !output.status.success()
        || h.len() != 64
        || !h
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("SHA-256 failed".into());
    }
    Ok(h.into())
}
fn input(path: &Path) -> Result<Input, String> {
    if path.extension().and_then(|x| x.to_str()) != Some("xeo") {
        return Err("error[CLI-001]: expected .xeo schema inputs".into());
    }
    let path = crate::policy::canonical_source(path)?;
    let manifest = crate::policy::discover(path.parent().ok_or("invalid input parent")?)?;
    let source = crate::policy::read_source(&path)?;
    let schema =
        db::parse_schema(&source).map_err(|d| d.render(&path.to_string_lossy(), &source))?;
    Ok(Input {
        path,
        source_hash: hash(source.as_bytes())?,
        manifest_hash: manifest.map(|m| hash(&m.raw)).transpose()?,
        schema_hash: hash(schema.snapshot_json().as_bytes())?,
        ddl_hash: hash(schema.ddl().as_bytes())?,
        schema,
    })
}
fn json_string(s: Option<&str>) -> String {
    // All values are compiler-validated ASCII identifiers or SHA-256 digests.
    s.map(|s| format!("\"{s}\""))
        .unwrap_or_else(|| "null".into())
}
fn report_input(i: &Input) -> String {
    format!("{{\"source_sha256\":\"{}\",\"schema_sha256\":\"{}\",\"ddl_sha256\":\"{}\",\"manifest_source_sha256\":{}}}",i.source_hash,i.schema_hash,i.ddl_hash,json_string(i.manifest_hash.as_deref()))
}
pub(super) fn execute(plan: bool, args: &[OsString]) -> Result<i32, String> {
    if args.len() != 2 || !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("error[CLI-001]: xeo db diff|plan OLD.xeo NEW.xeo (Linux x86_64 only)".into());
    }
    let old = input(Path::new(&args[0]))?;
    let new = input(Path::new(&args[1]))?;
    let (diff, _sql_hash, plan_hash, report) = review(&old, &new)?;
    if plan {
        if let Some(sql) = diff.sql() {
            publish(&new.path, &old.path, &plan_hash, sql, &report)?;
        }
    }
    print!("{report}");
    if plan && diff.status() == "blocked" {
        eprintln!("error[DB-014]: unsupported migration changes; no SQL generated or applied (previous artifacts are not current)");
        return Ok(1);
    }
    Ok(0)
}

fn review(
    old: &Input,
    new: &Input,
) -> Result<(db::migration::Diff, Option<String>, String, String), String> {
    let diff = db::migration::compare(&old.schema, &new.schema);
    let sql_hash = diff.sql().map(|s| hash(s.as_bytes())).transpose()?;
    let changes = diff
        .changes()
        .iter()
        .map(|c| {
            format!(
                "{{\"kind\":\"{}\",\"risk\":\"{}\",\"table\":{},\"field\":{},\"supported\":{}}}",
                c.kind,
                c.risk.name(),
                json_string(c.table.as_deref()),
                json_string(c.field.as_deref()),
                c.supported
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let canonical=format!("{{\n  \"format\":\"xeo-postgresql-migration-v1\",\n  \"compiler_version\":\"{}\",\n  \"old\":{},\n  \"new\":{},\n  \"status\":\"{}\",\n  \"changes\":[{}],\n  \"sql_sha256\":{},\n  \"database_connected\":false,\n  \"migration_applied\":false,\n  \"limitations\":[\"offline comparison only; actual target drift not checked\",\"ALTER TABLE may take ACCESS EXCLUSIVE locks and width checks may scan existing rows; no zero-downtime guarantee\",\"offline report authorizes no execution; optional migrate supports reviewed ordinary or tenant-scoped additions only, no destructive execution or rollback plans\",\"tenant catalog and older runtime expectations require coordinated rollout\"]\n}}\n",env!("CARGO_PKG_VERSION"),report_input(&old),report_input(&new),diff.status(),changes,json_string(sql_hash.as_deref()));
    let plan_hash = hash(canonical.as_bytes())?;
    let report = format!(
        "{},\n  \"plan_sha256\":\"{plan_hash}\"\n}}\n",
        canonical
            .strip_suffix("\n}\n")
            .ok_or("internal migration report invariant")?
    );
    Ok((diff, sql_hash, plan_hash, report))
}
fn publish(new: &Path, old: &Path, plan_hash: &str, sql: &str, report: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let fail = |s: &str| format!("error[DB-014]: {s}");
    let out = new.parent().ok_or("invalid source parent")?.join("build");
    match fs::symlink_metadata(&out) {
        Ok(m) if m.file_type().is_dir() => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(&out).map_err(|e| e.to_string())?
        }
        _ => return Err(fail("build output must be a real directory")),
    }
    if fs::canonicalize(&out).map_err(|e| e.to_string())? != out {
        return Err(fail("unexpected build directory identity"));
    }
    let base = append_suffix(
        &out.join(new.file_stem().ok_or("invalid source stem")?),
        &format!(".migration.{plan_hash}"),
    );
    let paths = [append_suffix(&base, ".sql"), append_suffix(&base, ".json")];
    let data = [sql.as_bytes(), report.as_bytes()];
    let mut existing = 0;
    for (path, bytes) in paths.iter().zip(data) {
        if path == new || path == old {
            return Err(fail("migration output overlaps source"));
        }
        match fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_file() && m.nlink() == 1 && m.len() == bytes.len() as u64 => {
                if fs::read(path).map_err(|e| e.to_string())? != bytes {
                    return Err(fail(
                        "existing migration artifact does not match exact content",
                    ));
                }
                existing += 1;
            }
            Ok(_) => {
                return Err(fail(
                    "existing migration artifact is not an exact regular single-link file",
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if existing == 1 {
        return Err(fail(
            "incomplete prior migration artifact pair; reconcile explicitly",
        ));
    }
    if existing == 0 {
        let stage = Stage::new(&out).map_err(|e| e.to_string())?;
        for (i, bytes) in data.into_iter().enumerate() {
            fs::write(stage.0.join(i.to_string()), bytes).map_err(|e| e.to_string())?
        }
        // No-clobber publication. A partial pair is invalid and never reused.
        for (i, path) in paths.iter().enumerate() {
            fs::hard_link(stage.0.join(i.to_string()), path).map_err(|e| {
                fail(&format!(
                    "cannot publish migration without replacement: {e}"
                ))
            })?
        }
    }
    eprintln!(
        "Migration SQL: {}\nMigration report: {}\nOffline only; review before applying.",
        paths[0].display(),
        paths[1].display()
    );
    Ok(())
}

#[cfg(feature = "libpq")]
struct MigrationConfig {
    port: u16,
    database: String,
    role: String,
    ca_hash: String,
}
#[cfg(feature = "libpq")]
fn config(raw: &[u8]) -> Result<MigrationConfig, String> {
    use std::collections::BTreeMap;
    let fail = || "error[DB-015]: invalid exact migration configuration".to_string();
    let text = std::str::from_utf8(raw).map_err(|_| fail())?;
    if !text
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err(fail());
    }
    let mut section = false;
    let mut keys = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap().trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if line == "[database.migration]" && !section {
            section = true;
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(fail)?;
        let k = k.trim_matches([' ', '\t']);
        let v = v.trim_matches([' ', '\t']);
        if !section
            || !matches!(k, "port" | "database" | "role" | "ca_sha256")
            || keys.insert(k, v).is_some()
        {
            return Err(fail());
        }
    }
    if keys.len() != 4 {
        return Err(fail());
    }
    let raw = keys["port"];
    let port = raw.parse::<u16>().map_err(|_| fail())?;
    if port == 0 || raw != port.to_string() {
        return Err(fail());
    }
    let quoted = |key: &str| -> Result<String, String> {
        let v = keys[key]
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(fail)?;
        if v.is_empty()
            || v.len() > 64
            || !v
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(fail());
        }
        Ok(v.into())
    };
    let ca_hash = quoted("ca_sha256")?;
    if ca_hash.len() != 64
        || !ca_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fail());
    }
    Ok(MigrationConfig {
        port,
        database: quoted("database")?,
        role: quoted("role")?,
        ca_hash,
    })
}
#[cfg(feature = "libpq")]
pub(super) fn apply(read_only: bool, args: &[OsString]) -> Result<i32, String> {
    use std::collections::BTreeMap;
    use xeo_postgres::{
        ApprovedMigration, MigrationError, MigrationReceipt, Password, RollbackCertainty,
    };
    let fail = |s: &str| format!("error[DB-015]: {s}");
    if args.len() != 10 || !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(fail("exact OLD NEW and four migration flags required"));
    }
    let mut flags = BTreeMap::new();
    for pair in args[2..].chunks_exact(2) {
        let k = pair[0].to_str().ok_or_else(|| fail("invalid flag"))?;
        if !matches!(
            k,
            "--plan-sha256" | "--migration-config" | "--ca" | "--secret-file"
        ) || flags.insert(k, &pair[1]).is_some()
        {
            return Err(fail("unknown or duplicate flag"));
        }
    }
    if flags.len() != 4 {
        return Err(fail("all four approval flags required"));
    }
    let old = input(Path::new(&args[0]))?;
    let new = input(Path::new(&args[1]))?;
    let (diff, sql_hash, plan_hash, _) = review(&old, &new)?;
    if flags["--plan-sha256"].to_str() != Some(&plan_hash)
        || diff.status() != "planned"
        || old.schema.has_updates()
        || new.schema.has_updates()
        || old.schema.has_outbox()
        || new.schema.has_outbox()
        || old.schema.is_tenant_scoped() != new.schema.is_tenant_scoped()
    {
        return Err(fail(
            "reviewed exact same-scope additive plan required; no connection attempted",
        ));
    }
    let c = config(&super::broker::snapshot(
        Path::new(flags["--migration-config"]),
        16384,
        false,
    )?)?;
    let ca = super::broker::snapshot(Path::new(flags["--ca"]), 256 * 1024, false)?;
    if hash(&ca)? != c.ca_hash {
        return Err(fail("CA SHA-256 mismatch; no connection attempted"));
    }
    let stage =
        Stage::new(new.path.parent().ok_or("invalid source parent")?).map_err(|e| e.to_string())?;
    let ca_path = stage.0.join("ca.crt");
    fs::write(&ca_path, ca).map_err(|_| fail("cannot stage approved CA"))?;
    let a = ApprovedMigration::new(
        c.port,
        &c.database,
        &c.role,
        &ca_path,
        &old.schema,
        &new.schema,
        &old.schema_hash,
        &new.schema_hash,
        &plan_hash,
        &sql_hash.ok_or_else(|| fail("missing SQL digest"))?,
    )
    .map_err(|_| fail("migration approval rejected"))?;
    let mut bytes = super::broker::snapshot(Path::new(flags["--secret-file"]), 4098, true)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let pwd = Password::new(&bytes);
    bytes.fill(0);
    let pwd = pwd.map_err(|_| fail("invalid credential"))?;
    match if read_only {
        xeo_postgres::migration_status(&a, &pwd)
    } else {
        xeo_postgres::migrate(&a, &pwd)
    } {
        Ok(MigrationReceipt::Ready) => {
            println!("Ready; old live catalog and history verified; plan_sha256={plan_hash}");
            Ok(0)
        }
        Ok(MigrationReceipt::Applied) => {
            println!("Migration committed; plan_sha256={plan_hash}");
            Ok(0)
        }
        Ok(MigrationReceipt::AlreadyApplied) => {
            println!("Already applied and live catalog verified; plan_sha256={plan_hash}");
            Ok(0)
        }
        Err(MigrationError::CommitUnknown) => {
            if read_only {
                eprintln!("error[DB-015]: read-only status completion outcome unknown; do not retry automatically");
            } else {
                eprintln!(
                    "error[DB-015]: migration commit outcome unknown; do not retry automatically"
                );
            }
            Ok(88)
        }
        Err(MigrationError::Failed { reason, rollback }) => {
            eprintln!("error[DB-015]: migration refused: {reason:?}; rollback {rollback:?}");
            Ok(if rollback == RollbackCertainty::Confirmed {
                1
            } else {
                87
            })
        }
        Err(e) => Err(fail(&format!("migration not applied: {e:?}"))),
    }
}

#[cfg(all(test, feature = "libpq"))]
mod tests {
    use super::*;
    #[test]
    fn strict_migration_config() {
        let good=format!("[database.migration]\nport=55433\ndatabase=\"testdb\"\nrole=\"migration_owner\"\nca_sha256=\"{}\"\n","a".repeat(64));
        let parsed = config(good.as_bytes()).unwrap();
        assert_eq!(parsed.port, 55433);
        assert_eq!(parsed.database, "testdb");
        assert_eq!(parsed.role, "migration_owner");
        for invalid in [
            good.replace("55433", "055433"),
            good.replace("55433", "0"),
            good.replace("migration_owner", "Migration"),
            good.replace("[database.migration]", "[database.writer]"),
            good.replace("a", &"A"),
            format!("{good}role=\"other\""),
            format!("{good}host=\"127.0.0.1\""),
            format!("{good}[database.migration]"),
            format!("{good}[database.primary]\nrole=\"reader\""),
            good.replace("ca_sha256", "password"),
            good.replace("testdb", "test=db"),
        ] {
            assert!(config(invalid.as_bytes()).is_err(), "{invalid}");
        }
    }
}
