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
    let canonical=format!("{{\n  \"format\":\"xeo-postgresql-migration-v1\",\n  \"compiler_version\":\"{}\",\n  \"old\":{},\n  \"new\":{},\n  \"status\":\"{}\",\n  \"changes\":[{}],\n  \"sql_sha256\":{},\n  \"database_connected\":false,\n  \"migration_applied\":false,\n  \"limitations\":[\"offline comparison only; actual target drift not checked\",\"ALTER TABLE may take ACCESS EXCLUSIVE locks and width checks may scan existing rows; no zero-downtime guarantee\",\"no destructive change approval or execution, rollback plan or live deployment supported\",\"tenant catalog and older runtime expectations require coordinated rollout\"]\n}}\n",env!("CARGO_PKG_VERSION"),report_input(&old),report_input(&new),diff.status(),changes,json_string(sql_hash.as_deref()));
    let plan_hash = hash(canonical.as_bytes())?;
    let report = format!(
        "{},\n  \"plan_sha256\":\"{plan_hash}\"\n}}\n",
        canonical
            .strip_suffix("\n}\n")
            .ok_or("internal migration report invariant")?
    );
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
