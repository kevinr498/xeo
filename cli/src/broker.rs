//! Trusted, explicitly invoked host broker for the finite native DB profile.
//! No raw SQL, ordinary application privileges, or credential-bearing child.
use super::{digest, tool, validate_elf};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, DirBuilder, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use xeo_compiler::{
    db::{self, LogicalType, Scalar},
    db_child, db_rollback_child, db_write_child,
};
use xeo_postgres::{
    ApprovedLoopback, ApprovedWritePair, Password, TypedValue, Value, WriteError, WriteReason,
    WriteStage,
};
type Result<T> = std::result::Result<T, String>;
fn fail(msg: &str) -> String {
    format!("error[DB-009]: {msg}")
}
struct Policy {
    port: u16,
    database: String,
    role: String,
    ca_sha256: String,
    query: String,
}
fn parse_policy(raw: &[u8]) -> Result<Policy> {
    let text = std::str::from_utf8(raw).map_err(|_| fail("invalid manifest UTF-8"))?;
    if !text
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Err(fail("manifest requires ASCII subset"));
    }
    let mut section = "";
    let mut tables = std::collections::BTreeSet::new();
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map(|x| x.0)
            .unwrap_or(line)
            .trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if matches!(line, "[security]" | "[database.primary]") {
            if !tables.insert(line) {
                return Err(fail("duplicate manifest table"));
            }
            section = line;
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| fail("invalid manifest assignment"))?;
        let (k, v) = (k.trim_matches([' ', '\t']), v.trim_matches([' ', '\t']));
        if !matches!(
            (section, k),
            ("[security]", "default")
                | (
                    "[database.primary]",
                    "port" | "database" | "role" | "ca_sha256" | "query"
                )
        ) {
            return Err(fail("unknown manifest table/key or mixed capability"));
        }
        if fields.insert(k, v).is_some() {
            return Err(fail("duplicate manifest key"));
        }
    }
    if tables.len() != 2 || fields.len() != 6 || fields.get("default") != Some(&"\"deny\"") {
        return Err(fail(
            "complete deny-by-default database-only manifest required",
        ));
    }
    let raw_port = fields["port"];
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| fail("invalid loopback port"))?;
    if port == 0 || port.to_string() != raw_port {
        return Err(fail("invalid canonical loopback port"));
    }
    let quoted = |k: &str| -> Result<String> {
        let v = fields[k]
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| fail("manifest string literal required"))?;
        if v.is_empty()
            || v.len() > 64
            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(fail("invalid manifest literal"));
        }
        Ok(v.into())
    };
    let ca_sha256 = quoted("ca_sha256")?;
    if ca_sha256.len() != 64
        || !ca_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fail("exact lowercase CA SHA-256 required"));
    }
    Ok(Policy {
        port,
        database: quoted("database")?,
        role: quoted("role")?,
        ca_sha256,
        query: quoted("query")?,
    })
}
struct Stage(PathBuf);
impl Stage {
    fn new(parent: &Path) -> Result<Self> {
        for i in 0..1000 {
            let path = parent.join(format!(".xeo-db-stage-{}-{i}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(fail("cannot create private staging directory")),
            }
        }
        Err(fail("cannot allocate private staging directory"))
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
pub(super) fn snapshot(path: &Path, max: usize, secret: bool) -> Result<Vec<u8>> {
    // Stable physical trusted host paths. No symlink/fifo/hardlink, mode
    // restrictions for password file. Do not log paths or secret contents.
    let path =
        crate::policy::canonical_source(path).map_err(|_| fail("invalid credential or CA path"))?;
    let m = fs::symlink_metadata(&path).map_err(|_| fail("cannot inspect credential or CA"))?;
    if !m.is_file()
        || m.nlink() != 1
        || m.len() == 0
        || m.len() > max as u64
        || secret && (m.mode() & 0o077 != 0 || m.uid() != unsafe { geteuid() })
    {
        return Err(fail("invalid credential or CA file attributes"));
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(crate::policy::SECURE_READ_FLAGS)
        .open(&path)
        .map_err(|_| fail("cannot open credential or CA"))?;
    let o = f
        .metadata()
        .map_err(|_| fail("cannot inspect credential or CA"))?;
    if !o.is_file()
        || o.dev() != m.dev()
        || o.ino() != m.ino()
        || o.nlink() != 1
        || secret && (o.mode() & 0o077 != 0 || o.uid() != unsafe { geteuid() })
    {
        return Err(fail("credential or CA identity changed"));
    }
    let mut b = Vec::with_capacity(max + 1);
    f.take((max + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|_| fail("cannot read credential or CA"))?;
    if b.is_empty() || b.len() > max {
        return Err(fail("credential or CA size invalid"));
    }
    Ok(b)
}
fn value(ty: &LogicalType, n: i128) -> Result<TypedValue> {
    let Scalar::Integer(i) = ty.scalar else {
        return Err(fail("integer-only native bridge"));
    };
    if !i.contains(n) {
        return Err(fail("integer range invalid"));
    }
    let v = match (i.signed, i.bits) {
        (true, 8) => Value::I8(n as i8),
        (true, 16) => Value::I16(n as i16),
        (true, 32) => Value::I32(n as i32),
        (true, 64) => Value::I64(n as i64),
        (false, 8) => Value::U8(n as u8),
        (false, 16) => Value::U16(n as u16),
        (false, 32) => Value::U32(n as u32),
        (false, 64) => Value::U64(n as u64),
        _ => return Err(fail("integer width unsupported")),
    };
    TypedValue::new(ty, v).map_err(|_| fail("invalid typed parameter"))
}
fn word(v: &Value) -> Option<u64> {
    Some(match v {
        Value::I8(n) => *n as u64,
        Value::I16(n) => *n as u64,
        Value::I32(n) => *n as u64,
        Value::I64(n) => *n as u64,
        Value::U8(n) => *n as u64,
        Value::U16(n) => *n as u64,
        Value::U32(n) => *n as u64,
        Value::U64(n) => *n,
        _ => return None,
    })
}
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    fn geteuid() -> u32;
}
fn wait_input(fd: i32, deadline: Instant) -> Result<()> {
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(3000) as i32;
    let mut p = PollFd {
        fd,
        events: 1,
        revents: 0,
    };
    if remaining == 0 || unsafe { poll(&mut p, 1, remaining) } != 1 || p.revents & (1 | 16) == 0 {
        return Err(fail("native child pipe timeout/failure"));
    }
    Ok(())
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn request_from(child: &mut ChildGuard, expected: &[u8]) -> Result<()> {
    if !matches!(
        expected.len(),
        db_child::REQUEST_BYTES | db_write_child::REQUEST_BYTES
    ) {
        return Err(fail("invalid native request length"));
    }
    let mut out = child
        .0
        .stdout
        .take()
        .ok_or_else(|| fail("missing child request pipe"))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; db_child::REQUEST_BYTES + 1];
    let mut n = 0;
    loop {
        wait_input(out.as_raw_fd(), deadline)?;
        let k = out
            .read(&mut buf[n..])
            .map_err(|_| fail("native child request failure"))?;
        if k == 0 {
            break;
        }
        n += k;
        if n > expected.len() {
            return Err(fail("extra native child request bytes"));
        }
    }
    if n != expected.len() || &buf[..n] != expected {
        return Err(fail("native child request differs from checked plan"));
    }
    Ok(())
}
fn finish(child: &mut ChildGuard, reply: &[u8]) -> Result<i32> {
    if !matches!(
        reply.len(),
        db_child::RESPONSE_BYTES | db_write_child::RESPONSE_BYTES
    ) {
        return Err(fail("invalid native response length"));
    }
    let mut input = child
        .0
        .stdin
        .take()
        .ok_or_else(|| fail("missing child reply pipe"))?;
    // One bounded PIPE_BUF-sized write to a fresh pipe; no other writer.
    input
        .write_all(reply)
        .map_err(|_| fail("native child reply failure"))?;
    drop(input);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(s) = child
            .0
            .try_wait()
            .map_err(|_| fail("native child wait failure"))?
        {
            return s
                .code()
                .ok_or_else(|| fail("native child killed by security policy"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(fail("native child did not finish"))
}
#[path = "input_values.rs"]
mod input_values;
pub fn run(args: &[OsString]) -> Result<i32> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(fail("native database broker requires Linux x86_64"));
    }
    let input_path = if args.len() == 7 && args[5] == "--inputs" {
        Some(Path::new(&args[6]))
    } else {
        None
    };
    if !(args.len() == 5 || input_path.is_some()) || args[1] != "--ca" || args[3] != "--secret-file"
    {
        return Err(fail(
            "usage: xeo db run SOURCE.xeo --ca FILE --secret-file FILE [--inputs FILE]",
        ));
    }
    let source = crate::policy::canonical_source(Path::new(&args[0]))?;
    if source.extension().and_then(|x| x.to_str()) != Some("xeo") {
        return Err(fail("expected Xeo source"));
    }
    let parent = source
        .parent()
        .ok_or_else(|| fail("invalid source parent"))?;
    let text = crate::policy::read_source(&source)?;
    if db::is_input_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_computed_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_verified_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_verified_pair_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_relational_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_relational_row_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_relational_transfer_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_read_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_nullable_record_read_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_record_read_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
        || db::is_input_optional_read_ordered_application(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            Some(input_path.ok_or_else(|| fail("input profile requires --inputs FILE"))?),
        );
    }
    if input_path.is_some() {
        return Err(fail(
            "--inputs is permitted only for explicit input profile",
        ));
    }
    if db::is_checked_conservation_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            true,
            true,
            true,
            true,
            true,
            true,
            None,
        );
    }
    if db::is_verified_conservation_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            true,
            true,
            true,
            true,
            true,
            false,
            None,
        );
    }
    if db::is_verified_row_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            true,
            true,
            true,
            true,
            false,
            false,
            None,
        );
    }
    if db::is_verified_version_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            true,
            true,
            true,
            false,
            false,
            false,
            None,
        );
    }
    if db::is_verified_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            false,
            false,
            true,
            false,
            false,
            false,
            None,
        );
    }
    if db::is_version_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            true,
            true,
            false,
            false,
            false,
            false,
            None,
        );
    }
    if db::is_update_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            false,
            true,
            false,
            false,
            false,
            false,
            false,
            None,
        );
    }
    if db::is_outbox_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            false,
            true,
            false,
            false,
            false,
            false,
            false,
            false,
            None,
        );
    }
    if db::is_tenant_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        return run_ordered_profile(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
            true,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            None,
        );
    }
    if db::is_ordered_application(&text).map_err(|d| d.render(&source.to_string_lossy(), &text))? {
        return run_ordered(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
        );
    }
    if db::is_mixed_application(&text).map_err(|d| d.render(&source.to_string_lossy(), &text))? {
        return run_mixed(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
        );
    }
    if db::is_write_application(&text).map_err(|d| d.render(&source.to_string_lossy(), &text))? {
        return run_write(
            &source,
            parent,
            &text,
            Path::new(&args[2]),
            Path::new(&args[4]),
        );
    }
    let app =
        db::parse_application(&text).map_err(|d| d.render(&source.to_string_lossy(), &text))?;
    let (_, raw) =
        crate::policy::discover_raw(parent)?.ok_or_else(|| fail("database manifest required"))?;
    let policy = parse_policy(&raw)?;
    if policy.query != app.query().name {
        return Err(fail("query is not approved by manifest"));
    }
    let stage = Stage::new(parent)?;
    let ca = stage.0.join("approved-ca");
    fs::write(&ca, snapshot(Path::new(&args[2]), 256 * 1024, false)?)
        .map_err(|_| fail("cannot stage CA snapshot"))?;
    if digest(&ca)? != policy.ca_sha256 {
        return Err(fail("CA digest mismatch"));
    }
    let approved = ApprovedLoopback::new(policy.port, &policy.database, &policy.role, &ca)
        .map_err(|_| fail("invalid approved endpoint"))?;
    let mut bytes = snapshot(Path::new(&args[4]), 4098, true)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let pass = Password::new(&bytes);
    for b in &mut bytes {
        unsafe { std::ptr::write_volatile(b, 0) }
    }
    let pass = pass.map_err(|_| fail("invalid password secret"))?;
    // Bind effective policy, schema and exactly one checked invocation, not a
    // filename or mutable adjacent report. Password/path never enter the plan.
    let canonical = if let Some(handler) = app.handler() {
        let source_file = stage.0.join("source.input");
        fs::write(&source_file, text.as_bytes())
            .map_err(|_| fail("cannot stage source identity"))?;
        let source_sha = digest(&source_file)?;
        format!("xeo-db-broker-v2\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nquery={}\nparameter={}\nhandler={}\nsource_sha256={}\n{}",policy.port,policy.database,policy.role,policy.ca_sha256,policy.query,app.parameter(),handler.name(),source_sha,app.schema().snapshot_json())
    } else {
        format!("xeo-db-broker-v1\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nquery={}\nparameter={}\nexpected={}\n{}",policy.port,policy.database,policy.role,policy.ca_sha256,policy.query,app.parameter(),app.expected().expect("checked assertion"),app.schema().snapshot_json())
    };
    let plan_file = stage.0.join("plan");
    fs::write(&plan_file, canonical).map_err(|_| fail("cannot stage plan"))?;
    let h = digest(&plan_file)?;
    let mut fp = [0; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
            .map_err(|_| fail("invalid plan digest"))?;
    }
    let a = stage.0.join("child.S");
    let o = stage.0.join("child.o");
    let exe = stage.0.join("child");
    fs::write(&a, db_child::generate(&app, &fp))
        .map_err(|_| fail("cannot stage child assembly"))?;
    tool(
        Command::new("as").arg("--64").arg("-o").arg(&o).arg(&a),
        "GNU assembler",
    )?;
    tool(
        Command::new("ld")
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
            .arg(&o),
        "GNU linker",
    )?;
    validate_elf(&exe)?;
    let expected_request = db_child::request(&app, &fp);
    let mut child = ChildGuard(
        Command::new(&exe)
            .env_clear()
            .current_dir(&stage.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| fail("cannot start native child"))?,
    );
    request_from(&mut child, &expected_request)?;
    if child
        .0
        .try_wait()
        .map_err(|_| fail("native child state unavailable"))?
        .is_some()
    {
        return Err(fail("native child exited before database read"));
    }
    let param = value(&app.query().parameters[0].ty, app.parameter())?;
    let rows = xeo_postgres::read(&approved, &pass, app.schema(), &app.query().name, &[param]);
    let (status, result) = match rows {
        Ok(rows) if rows.is_empty() => (1, 0),
        Ok(rows)
            if rows.len() == 1
                && rows[0].len() == 1
                && rows[0][0].logical_type() == &app.query().projection[0].ty =>
        {
            (
                0,
                word(
                    rows[0][0]
                        .value()
                        .ok_or_else(|| fail("unexpected null decoded result"))?,
                )
                .ok_or_else(|| fail("unexpected decoded result type"))?,
            )
        }
        Ok(_) => (2, 0),
        Err(e) => {
            eprintln!("error[DB-009]: {e}");
            (2, 0)
        }
    };
    let exit = finish(
        &mut child,
        &db_child::response_for(&app, &fp, status, result),
    )?;
    let valid = if app.handler().is_some() {
        // The ordinary compiled handler alone decides true/false/trap, not
        // a second host evaluator. No handler executes for DB failure.
        match status {
            0 | 1 => matches!(exit, 0 | 70 | 82),
            2 => exit == 80,
            _ => false,
        }
    } else {
        let wanted = match status {
            1 => 79,
            2 => 80,
            0 if Some(result) == app.expected_word() => 0,
            0 => 82,
            _ => 81,
        };
        exit == wanted
    };
    if !valid {
        return Err(fail("unexpected native child status"));
    }
    if app.handler().is_some() && status != 2 {
        let row = if status == 0 { "present" } else { "absent" };
        if exit == 0 {
            println!("Native DB handler accepted {row} row (plan SHA-256 {h}; one committed read-only transaction).");
        } else {
            eprintln!("error[DB-009]: native DB handler failed (row {row}, status {exit}; read-only transaction already committed)");
        }
    } else if exit == 0 {
        println!(
            "Native DB assertion passed (plan SHA-256 {h}; one committed read-only transaction)."
        );
    } else {
        eprintln!("error[DB-009]: native DB assertion failed (status {exit})");
    }
    Ok(exit)
}

struct WriterPolicy {
    port: u16,
    database: String,
    role: String,
    ca_sha256: String,
    first: String,
    second: String,
}
fn parse_writer_policy(raw: &[u8]) -> Result<WriterPolicy> {
    let text = std::str::from_utf8(raw).map_err(|_| fail("invalid writer manifest UTF-8"))?;
    if !text
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Err(fail("writer manifest requires ASCII subset"));
    }
    let mut section = "";
    let mut tables = std::collections::BTreeSet::new();
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map(|x| x.0)
            .unwrap_or(line)
            .trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if matches!(line, "[security]" | "[database.writer]") {
            if !tables.insert(line) {
                return Err(fail("duplicate writer manifest table"));
            }
            section = line;
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| fail("invalid writer manifest assignment"))?;
        let (k, v) = (k.trim_matches([' ', '\t']), v.trim_matches([' ', '\t']));
        if !matches!(
            (section, k),
            ("[security]", "default")
                | (
                    "[database.writer]",
                    "port" | "database" | "role" | "ca_sha256" | "first" | "second"
                )
        ) {
            return Err(fail(
                "unknown writer manifest table/key or mixed capability",
            ));
        }
        if fields.insert(k, v).is_some() {
            return Err(fail("duplicate writer manifest key"));
        }
    }
    if tables.len() != 2 || fields.len() != 7 || fields.get("default") != Some(&"\"deny\"") {
        return Err(fail(
            "complete deny-by-default writer-only manifest required",
        ));
    }
    let raw_port = fields["port"];
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| fail("invalid writer loopback port"))?;
    if port == 0 || port.to_string() != raw_port {
        return Err(fail("invalid canonical writer loopback port"));
    }
    let quoted = |key: &str| -> Result<String> {
        let v = fields[key]
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| fail("writer manifest string literal required"))?;
        if v.is_empty()
            || v.len() > 64
            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(fail("invalid writer manifest literal"));
        }
        Ok(v.into())
    };
    let ca_sha256 = quoted("ca_sha256")?;
    if ca_sha256.len() != 64
        || !ca_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fail("exact lowercase CA SHA-256 required"));
    }
    let first = quoted("first")?;
    let second = quoted("second")?;
    if first == second {
        return Err(fail("writer approval requires two distinct ordered plans"));
    }
    Ok(WriterPolicy {
        port,
        database: quoted("database")?,
        role: quoted("role")?,
        ca_sha256,
        first,
        second,
    })
}
struct MixedPolicy {
    port: u16,
    database: String,
    role: String,
    ca_sha256: String,
    lookup: String,
    insert: String,
}
fn parse_mixed_policy(raw: &[u8]) -> Result<MixedPolicy> {
    let text = std::str::from_utf8(raw).map_err(|_| fail("invalid mixed manifest UTF-8"))?;
    if !text
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Err(fail("mixed manifest requires ASCII subset"));
    }
    let mut section = "";
    let mut tables = std::collections::BTreeSet::new();
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map(|x| x.0)
            .unwrap_or(line)
            .trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if matches!(line, "[security]" | "[database.mixed]") {
            if !tables.insert(line) {
                return Err(fail("duplicate mixed manifest table"));
            }
            section = line;
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| fail("invalid mixed manifest assignment"))?;
        let (k, v) = (k.trim_matches([' ', '\t']), v.trim_matches([' ', '\t']));
        if !matches!(
            (section, k),
            ("[security]", "default")
                | (
                    "[database.mixed]",
                    "port" | "database" | "role" | "ca_sha256" | "lookup" | "insert"
                )
        ) {
            return Err(fail("unknown mixed manifest table/key or mixed capability"));
        }
        if fields.insert(k, v).is_some() {
            return Err(fail("duplicate mixed manifest key"));
        }
    }
    if tables.len() != 2 || fields.len() != 7 || fields.get("default") != Some(&"\"deny\"") {
        return Err(fail(
            "complete deny-by-default mixed-only manifest required",
        ));
    }
    let raw_port = fields["port"];
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| fail("invalid mixed loopback port"))?;
    if port == 0 || port.to_string() != raw_port {
        return Err(fail("invalid canonical mixed loopback port"));
    }
    let quoted = |key: &str| -> Result<String> {
        let v = fields[key]
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| fail("mixed manifest string literal required"))?;
        if v.is_empty()
            || v.len() > 64
            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(fail("invalid mixed manifest literal"));
        }
        Ok(v.into())
    };
    let ca_sha256 = quoted("ca_sha256")?;
    if ca_sha256.len() != 64
        || !ca_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fail("exact lowercase CA SHA-256 required"));
    }
    let lookup = quoted("lookup")?;
    let insert = quoted("insert")?;
    if lookup == insert {
        return Err(fail("mixed approval requires two distinct ordered plans"));
    }
    Ok(MixedPolicy {
        port,
        database: quoted("database")?,
        role: quoted("role")?,
        ca_sha256,
        lookup,
        insert,
    })
}
enum OrderedIdentity {
    Role(String),
    Tenant { uuid: [u8; 16], canonical: String },
}
struct OrderedPolicy {
    port: u16,
    database: String,
    identity: OrderedIdentity,
    ca_sha256: String,
    steps: Vec<(db::OrderedKind, String)>,
    inputs: Vec<(String, String)>,
    native_input: Option<String>,
    second_native_input: Option<String>,
    optional_steps: std::collections::BTreeSet<usize>,
    record_steps: std::collections::BTreeSet<usize>,
}
#[cfg(test)]
fn parse_ordered_policy(raw: &[u8]) -> Result<OrderedPolicy> {
    parse_ordered_policy_for(raw, false)
}
#[cfg(test)]
fn parse_ordered_policy_for(raw: &[u8], tenant: bool) -> Result<OrderedPolicy> {
    parse_ordered_policy_profile(raw, tenant, false)
}
#[cfg(test)]
fn parse_ordered_policy_profile(raw: &[u8], tenant: bool, outbox: bool) -> Result<OrderedPolicy> {
    parse_ordered_policy_modes(raw, tenant, outbox, false)
}
#[cfg(test)]
fn parse_ordered_policy_modes(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_version(raw, tenant, outbox, update, false)
}
#[cfg(test)]
fn parse_ordered_policy_version(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_verified(raw, tenant, outbox, update, version, false)
}
#[cfg(test)]
fn parse_ordered_policy_verified(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_row(raw, tenant, outbox, update, version, verified, false)
}
#[cfg(test)]
fn parse_ordered_policy_row(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_conservation(
        raw, tenant, outbox, update, version, verified, strict_row, false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_conservation(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_checked(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_checked(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_pair_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_pair_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_relational_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_relational_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_row_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        relational,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_row_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
    input_row: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_transfer_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        relational,
        input_row,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_transfer_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
    input_row: bool,
    transfer: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_read_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        relational,
        input_row,
        transfer,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_read_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
    input_row: bool,
    transfer: bool,
    read_only: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_optional_read_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        relational,
        input_row,
        transfer,
        read_only,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_optional_read_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
    input_row: bool,
    transfer: bool,
    read_only: bool,
    optional_read: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_record_read_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        relational,
        input_row,
        transfer,
        read_only,
        optional_read,
        false,
    )
}
#[cfg(test)]
fn parse_ordered_policy_input_record_read_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
    input_row: bool,
    transfer: bool,
    read_only: bool,
    optional_read: bool,
    record_read: bool,
) -> Result<OrderedPolicy> {
    parse_ordered_policy_input_nullable_record_read_mode(
        raw,
        tenant,
        outbox,
        update,
        version,
        verified,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        pair,
        relational,
        input_row,
        transfer,
        read_only,
        optional_read,
        record_read,
        false,
    )
}
fn parse_ordered_policy_input_nullable_record_read_mode(
    raw: &[u8],
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_profile: bool,
    computed: bool,
    pair: bool,
    relational: bool,
    input_row: bool,
    transfer: bool,
    read_only: bool,
    optional_read: bool,
    record_read: bool,
    nullable_record: bool,
) -> Result<OrderedPolicy> {
    if usize::from(tenant) + usize::from(outbox) + usize::from(update) > 1 {
        return Err(fail("mixed ordered profile unsupported"));
    }
    if version && !update {
        return Err(fail("version profile requires update"));
    }
    if verified && (tenant || outbox || (update != version)) {
        return Err(fail(
            "verified profile must be ordinary or explicitly versioned",
        ));
    }
    if strict_row && !(verified && version && update && !tenant && !outbox) {
        return Err(fail("strict row requires verified version authority"));
    }
    if conservation && !strict_row {
        return Err(fail("conservation requires strict row authority"));
    }
    if checked && !conservation {
        return Err(fail("checked conservation requires conservation authority"));
    }
    if input_profile
        && (tenant
            || outbox
            || (update && !input_row)
            || (version && !input_row)
            || (verified && !computed)
            || strict_row
            || conservation
            || checked)
    {
        return Err(fail("input profile must be ordinary"));
    }
    let expected_table = if nullable_record {
        "[database.input_nullable_record_read_plan]"
    } else if record_read {
        "[database.input_record_read_plan]"
    } else if optional_read {
        "[database.input_optional_read_plan]"
    } else if read_only {
        "[database.input_read_plan]"
    } else if transfer {
        "[database.input_relational_transfer_plan]"
    } else if input_row {
        "[database.input_relational_row_plan]"
    } else if relational {
        "[database.input_relational_plan]"
    } else if pair {
        "[database.input_verified_pair_plan]"
    } else if computed && verified {
        "[database.input_verified_plan]"
    } else if computed {
        "[database.input_computed_plan]"
    } else if input_profile {
        "[database.input_plan]"
    } else if checked {
        "[database.verified_conservation_checked_plan]"
    } else if conservation {
        "[database.verified_conservation_plan]"
    } else if strict_row {
        "[database.verified_row_plan]"
    } else if verified && version {
        "[database.verified_version_plan]"
    } else if verified {
        "[database.verified_plan]"
    } else if version {
        "[database.version_plan]"
    } else if update {
        "[database.update_plan]"
    } else if outbox {
        "[database.outbox_plan]"
    } else if tenant {
        "[database.tenant_plan]"
    } else {
        "[database.plan]"
    };
    let text = std::str::from_utf8(raw).map_err(|_| fail("invalid ordered manifest UTF-8"))?;
    if !text
        .bytes()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return Err(fail("ordered manifest requires ASCII subset"));
    }
    let mut section = "";
    let mut tables = std::collections::BTreeSet::new();
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let line = line
            .split_once('#')
            .map(|x| x.0)
            .unwrap_or(line)
            .trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if line == "[security]" || line == expected_table {
            if !tables.insert(line) {
                return Err(fail("duplicate ordered manifest table"));
            }
            section = line;
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| fail("invalid ordered manifest assignment"))?;
        let (k, v) = (k.trim_matches([' ', '\t']), v.trim_matches([' ', '\t']));
        let approved_key = (section == "[security]" && k == "default")
            || (section == expected_table
                && (matches!(k, "port" | "database" | "ca_sha256" | "steps")
                    || (input_profile && k == "inputs")
                    || (computed && !pair && k == "native_input")
                    || (pair && k == "native_inputs")
                    || k == if tenant { "tenant_id" } else { "role" }));
        if !approved_key {
            return Err(fail("unknown ordered manifest key or mixed capability"));
        }
        if fields.insert(k, v).is_some() {
            return Err(fail("duplicate ordered manifest key"));
        }
    }
    if tables.len() != 2
        || fields.len()
            != if computed {
                8
            } else if input_profile {
                7
            } else {
                6
            }
        || fields.get("default") != Some(&"\"deny\"")
    {
        return Err(fail(
            "complete deny-by-default ordered-only manifest required",
        ));
    }
    let raw_port = fields["port"];
    let port = raw_port
        .parse::<u16>()
        .map_err(|_| fail("invalid ordered loopback port"))?;
    if port == 0 || port.to_string() != raw_port {
        return Err(fail("invalid canonical ordered loopback port"));
    }
    let literal = |v: &str| -> Result<String> {
        let v = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| fail("ordered manifest string literal required"))?;
        if v.is_empty()
            || v.len() > 64
            || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(fail("invalid ordered manifest literal"));
        }
        Ok(v.into())
    };
    let ca_sha256 = literal(fields["ca_sha256"])?;
    if ca_sha256.len() != 64
        || !ca_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(fail("exact lowercase CA SHA-256 required"));
    }
    let entries = fields["steps"]
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .ok_or_else(|| fail("ordered steps must be a literal list"))?;
    let mut steps = Vec::new();
    let mut optional_steps = std::collections::BTreeSet::new();
    let mut record_steps = std::collections::BTreeSet::new();
    for entry in entries.split(',') {
        let e = entry.trim_matches([' ', '\t']);
        let e = e
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| fail("ordered step must be literal kind:name"))?;
        let (k, n) = e
            .split_once(':')
            .ok_or_else(|| fail("ordered step must be kind:name"))?;
        let kind = match k {
            "read" if read_only => db::OrderedKind::Lookup,
            "nullable_record" if nullable_record => {
                record_steps.insert(steps.len());
                db::OrderedKind::Lookup
            }
            "record" if record_read && !nullable_record => {
                record_steps.insert(steps.len());
                db::OrderedKind::Lookup
            }
            "optional" if optional_read => {
                optional_steps.insert(steps.len());
                db::OrderedKind::Lookup
            }
            "lookup" if !read_only => db::OrderedKind::Lookup,
            "insert" if !read_only => db::OrderedKind::Insert,
            "enqueue" if outbox => db::OrderedKind::Enqueue,
            "update" if update => db::OrderedKind::Update,
            _ => return Err(fail("unknown ordered step kind")),
        };
        if n.is_empty()
            || n.len() > 63
            || !n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(fail("invalid ordered step name"));
        }
        steps.push((kind, n.to_owned()));
        if steps.len() > db::MAX_ORDERED_DB_STEPS {
            return Err(fail("ordered step limit exceeded"));
        }
    }
    let insert = steps.iter().any(|(k, _)| *k == db::OrderedKind::Insert);
    let lookup = steps.iter().any(|(k, _)| *k == db::OrderedKind::Lookup);
    let valid = if read_only {
        lookup && steps.iter().all(|(k, _)| *k == db::OrderedKind::Lookup)
    } else if update {
        steps.iter().any(|(k, _)| *k == db::OrderedKind::Update) && (insert || lookup)
    } else if outbox {
        insert
            && steps
                .iter()
                .filter(|(k, _)| *k == db::OrderedKind::Enqueue)
                .count()
                == 1
            && steps.last().map(|(k, _)| *k) == Some(db::OrderedKind::Enqueue)
    } else {
        lookup && insert
    };
    if record_read && record_steps.is_empty() {
        return Err(fail("record read manifest requires explicit record step"));
    }
    if optional_read && optional_steps.is_empty() {
        return Err(fail(
            "optional read manifest requires explicit optional step",
        ));
    }
    if steps.len() < 2 || !valid {
        return Err(fail(if update {
            "update manifest requires UPDATE and another Lookup/INSERT"
        } else if outbox {
            "outbox manifest requires business INSERT and exactly one final enqueue"
        } else {
            "ordered manifest must approve both kinds"
        }));
    }
    let mut inputs = Vec::new();
    if input_profile {
        let list = fields
            .get("inputs")
            .ok_or_else(|| fail("input signature required"))?
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .ok_or_else(|| fail("input signature list required"))?;
        let mut seen = std::collections::BTreeSet::new();
        for e in list.split(',') {
            let e = e
                .trim_matches([' ', '\t'])
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .ok_or_else(|| fail("input signature entry required"))?;
            let (n, t) = e
                .split_once(':')
                .ok_or_else(|| fail("input signature requires name:type"))?;
            let valid = |s: &str| {
                !s.is_empty()
                    && s.len() <= 63
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            };
            if !valid(n) || !valid(t) || !seen.insert(n) || inputs.len() >= 16 {
                return Err(fail("invalid input signature"));
            }
            inputs.push((n.into(), t.into()));
        }
        if inputs.is_empty() {
            return Err(fail("nonempty input signature required"));
        }
    }
    let (native_input, second_native_input) = if pair {
        let raw = fields
            .get("native_inputs")
            .and_then(|v| v.strip_prefix('['))
            .and_then(|v| v.strip_suffix(']'))
            .ok_or_else(|| fail("ordered native input signatures required"))?;
        let list = raw
            .split(',')
            .map(|v| {
                v.trim_matches([' ', '\t'])
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .ok_or_else(|| fail("invalid native input signature"))
            })
            .collect::<Result<Vec<_>>>()?;
        if list.len() != 2
            || list[0] == list[1]
            || !list
                .iter()
                .all(|sig| inputs.iter().any(|(n, t)| format!("{n}:{t}") == *sig))
        {
            return Err(fail("exact two distinct native input signatures required"));
        }
        (Some(list[0].to_owned()), Some(list[1].to_owned()))
    } else if computed {
        let sig = fields
            .get("native_input")
            .and_then(|v| v.strip_prefix('"'))
            .and_then(|v| v.strip_suffix('"'))
            .ok_or_else(|| fail("native input signature required"))?;
        if !inputs.iter().any(|(n, t)| format!("{n}:{t}") == sig) {
            return Err(fail(
                "native input signature differs from input declaration",
            ));
        }
        (Some(sig.to_owned()), None)
    } else {
        (None, None)
    };
    let identity = if tenant {
        let id = fields["tenant_id"]
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| fail("exact canonical tenant UUID literal required"))?;
        let bytes = id.as_bytes();
        if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|&i| bytes[i] != b'-') {
            return Err(fail("exact canonical tenant UUID literal required"));
        }
        let mut compact = String::new();
        for (i, &b) in bytes.iter().enumerate() {
            if [8, 13, 18, 23].contains(&i) {
                continue;
            }
            if !b.is_ascii_digit() && !matches!(b, b'a'..=b'f') {
                return Err(fail("exact lowercase tenant UUID required"));
            }
            compact.push(b as char);
        }
        let mut uuid = [0; 16];
        for (i, b) in uuid.iter_mut().enumerate() {
            *b = u8::from_str_radix(&compact[i * 2..i * 2 + 2], 16)
                .map_err(|_| fail("invalid tenant UUID"))?
        }
        OrderedIdentity::Tenant {
            uuid,
            canonical: id.into(),
        }
    } else {
        OrderedIdentity::Role(literal(fields["role"])?)
    };
    Ok(OrderedPolicy {
        port,
        database: literal(fields["database"])?,
        identity,
        ca_sha256,
        steps,
        inputs,
        native_input,
        second_native_input,
        optional_steps,
        record_steps,
    })
}
fn bind_write_value(ty: &LogicalType, v: &db::WriteValue) -> Result<TypedValue> {
    match v {
        db::WriteValue::Integer(n) => value(ty, *n),
        db::WriteValue::Bool(b) => {
            TypedValue::new(ty, Value::Bool(*b)).map_err(|_| fail("invalid checked Bool parameter"))
        }
        db::WriteValue::Text(t) => TypedValue::new(ty, Value::Text(t.clone()))
            .map_err(|_| fail("invalid checked String parameter")),
        db::WriteValue::Uuid(id) => TypedValue::new(ty, Value::Uuid(*id))
            .map_err(|_| fail("invalid checked UUID parameter")),
    }
}
fn write_outcome(error: WriteError) -> db_write_child::Outcome {
    use db_write_child::Outcome as O;
    match error {
        WriteError::Approval | WriteError::Preflight { .. } | WriteError::Connect(_) => {
            O::NoDispatch
        }
        WriteError::Begin => O::BeginFailed,
        WriteError::Statement {
            stage: WriteStage::First,
            ..
        } => O::FirstRolledBack,
        WriteError::Statement {
            stage: WriteStage::Second,
            ..
        } => O::SecondRolledBack,
        WriteError::Statement {
            stage: WriteStage::Begin,
            ..
        }
        | WriteError::RollbackFailed { .. } => O::RollbackUnconfirmed,
        WriteError::CommitUnknown => O::CommitUnknown,
    }
}
/// Preserve the trusted runtime outcome independently of native receipt delivery.
fn receipt_failure(outcome: db_write_child::Outcome, receipt: Result<i32>) -> Option<String> {
    match receipt{
        Ok(code) if code==outcome.exit_code()=>None,
        _=>Some(format!("error[DB-012]: database outcome: {}; native receipt failed; do not retry automatically",outcome.description())),
    }
}
fn rollback_reason(error: WriteError) -> Option<db_rollback_child::Reason> {
    use db_rollback_child::Reason as R;
    let WriteError::Statement {
        stage: WriteStage::First | WriteStage::Second,
        reason,
    } = error
    else {
        return None;
    };
    Some(match reason {
        WriteReason::Unique => R::Unique,
        WriteReason::ForeignKey => R::ForeignKey,
        WriteReason::Check => R::Check,
        WriteReason::NotNull => R::NotNull,
        WriteReason::PermissionDenied => R::PermissionDenied,
        WriteReason::Other => R::Other,
        WriteReason::AffectedRows => R::AffectedRows,
    })
}
/// Handler can acknowledge confirmed rollback only. It cannot change actual
/// database outcome or disguise a failed/unknown commit as success.
fn checked_rollback_receipt(
    outcome: db_write_child::Outcome,
    reason: Option<db_rollback_child::Reason>,
    receipt: Result<i32>,
) -> std::result::Result<i32, String> {
    use db_write_child::Outcome as O;
    let rolled = matches!(outcome, O::FirstRolledBack | O::SecondRolledBack);
    if let Ok(code) = receipt {
        if rolled && reason.is_some() && matches!(code, 70 | 90) {
            return Ok(code);
        }
        if code == outcome.exit_code() && rolled == reason.is_some() {
            return Ok(code);
        }
    }
    let reason = reason
        .map(|r| format!("; reason {}", r.name()))
        .unwrap_or_default();
    Err(format!("error[DB-012]: database outcome: {}{reason}; native receipt failed; do not retry automatically",outcome.description()))
}
#[path = "staged_broker.rs"]
mod staged;
fn run_write(
    source: &Path,
    parent: &Path,
    text: &str,
    ca_path: &Path,
    secret_path: &Path,
) -> Result<i32> {
    let app =
        db::parse_write_application(text).map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let (_, raw) =
        crate::policy::discover_raw(parent)?.ok_or_else(|| fail("writer manifest required"))?;
    let policy = parse_writer_policy(&raw)?;
    let plans = app.plans();
    if policy.first != plans[0].name() || policy.second != plans[1].name() {
        return Err(fail(
            "transaction INSERT order differs from explicit writer approval",
        ));
    }
    let [first, second] = app.values();
    let bind = |p: &db::Insert, values: &[db::WriteValue]| -> Result<Vec<TypedValue>> {
        if p.parameters().len() != values.len() {
            return Err(fail("invalid checked INSERT parameter count"));
        }
        p.parameters()
            .iter()
            .zip(values)
            .map(|(p, v)| bind_write_value(&p.ty, v))
            .collect()
    };
    let first = bind(plans[0], first)?;
    let second = bind(plans[1], second)?;
    let stage = Stage::new(parent)?;
    let ca = stage.0.join("approved-ca");
    fs::write(&ca, snapshot(ca_path, 256 * 1024, false)?)
        .map_err(|_| fail("cannot stage writer CA snapshot"))?;
    if digest(&ca)? != policy.ca_sha256 {
        return Err(fail("writer CA digest mismatch"));
    }
    let approved = ApprovedWritePair::new(
        policy.port,
        &policy.database,
        &policy.role,
        &ca,
        app.schema(),
        &policy.first,
        &policy.second,
    )
    .map_err(|_| fail("invalid approved writer endpoint or plans"))?;
    let mut bytes = snapshot(secret_path, 4098, true)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let pass = Password::new(&bytes);
    for b in &mut bytes {
        unsafe { std::ptr::write_volatile(b, 0) }
    }
    let pass = pass.map_err(|_| fail("invalid writer password secret"))?;
    let source_file = stage.0.join("source.input");
    fs::write(&source_file, text.as_bytes())
        .map_err(|_| fail("cannot stage write source identity"))?;
    let schema_file = stage.0.join("schema.input");
    fs::write(&schema_file, app.schema().snapshot_json())
        .map_err(|_| fail("cannot stage write schema identity"))?;
    let args_file = stage.0.join("arguments.input");
    fs::write(&args_file, app.canonical_arguments())
        .map_err(|_| fail("cannot stage checked write arguments identity"))?;
    let canonical = if app.staged() {
        let handler = app.rollback_handler().expect("checked staged handler");
        format!("xeo-db-broker-v5\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nfirst={}\nsecond={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nhandler={}\nprofile=staged-inner-catch\n",policy.port,policy.database,policy.role,policy.ca_sha256,policy.first,policy.second,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,handler.name())
    } else if let Some(handler) = app.rollback_handler() {
        format!("xeo-db-broker-v4\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nfirst={}\nsecond={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nhandler={}\n",policy.port,policy.database,policy.role,policy.ca_sha256,policy.first,policy.second,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,handler.name())
    } else {
        format!("xeo-db-broker-v3\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nfirst={}\nsecond={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\n",policy.port,policy.database,policy.role,policy.ca_sha256,policy.first,policy.second,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?)
    };

    let plan_file = stage.0.join("plan");
    fs::write(&plan_file, canonical).map_err(|_| fail("cannot stage write plan"))?;
    let h = digest(&plan_file)?;
    let mut fp = [0; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
            .map_err(|_| fail("invalid write plan digest"))?;
    }
    let a = stage.0.join("child.S");
    let o = stage.0.join("child.o");
    let exe = stage.0.join("child");
    fs::write(
        &a,
        if app.staged() {
            xeo_compiler::db_staged_child::generate(&app, &fp)
        } else if app.rollback_handler().is_some() {
            db_rollback_child::generate(&app, &fp)
        } else {
            db_write_child::generate(&app, &fp)
        },
    )
    .map_err(|_| fail("cannot stage write child assembly"))?;
    tool(
        Command::new("as").arg("--64").arg("-o").arg(&o).arg(&a),
        "GNU assembler",
    )?;
    tool(
        Command::new("ld")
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
            .arg(&o),
        "GNU linker",
    )?;
    validate_elf(&exe)?;
    let mut child = ChildGuard(
        Command::new(&exe)
            .env_clear()
            .current_dir(&stage.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| fail("cannot start native write child"))?,
    );
    if app.staged() {
        return staged::run(&mut child, &fp, &h, &approved, &pass, &first, &second);
    }
    let request = if app.rollback_handler().is_some() {
        db_rollback_child::request(&fp)
    } else {
        db_write_child::request(&fp)
    };
    request_from(&mut child, &request)?;
    if child
        .0
        .try_wait()
        .map_err(|_| fail("native child state unavailable"))?
        .is_some()
    {
        return Err(fail("native child exited before write transaction"));
    }
    // Exactly one invocation of the sealed transaction API, never a retry.
    let (outcome, reason) = match xeo_postgres::write_pair(&approved, &pass, &first, &second) {
        Ok(_receipt) => (db_write_child::Outcome::Committed, None),
        Err(error) => {
            eprintln!("error[DB-012]: {error}");
            (write_outcome(error), rollback_reason(error))
        }
    };
    if app.rollback_handler().is_some() {
        let exit = match checked_rollback_receipt(
            outcome,
            reason,
            finish(
                &mut child,
                &db_rollback_child::response(&fp, outcome, reason),
            ),
        ) {
            Ok(code) => code,
            Err(message) => {
                eprintln!("{message}");
                return Ok(89);
            }
        };
        if let Some(r) = reason {
            let handler = match exit {
                90 => "typed rollback handler accepted",
                70 => "typed rollback handler arithmetic failure",
                _ => "typed rollback handler declined",
            };
            eprintln!("error[DB-013]: database outcome: {}; reason {}; {} (native status {exit}; no automatic retry)",outcome.description(),r.name(),handler);
        } else if outcome == db_write_child::Outcome::Committed {
            println!("Native DB transaction confirmed committed (plan SHA-256 {h}; affected rows [1, 1]).");
        } else {
            eprintln!("error[DB-012]: database outcome: {} (native status {exit}; rollback handler not invoked; no automatic retry)",outcome.description());
        }
        return Ok(exit);
    }
    if let Some(message) = receipt_failure(
        outcome,
        finish(&mut child, &db_write_child::response(&fp, outcome)),
    ) {
        eprintln!("{message}");
        return Ok(89);
    }
    if outcome == db_write_child::Outcome::Committed {
        println!(
            "Native DB transaction confirmed committed (plan SHA-256 {h}; affected rows [1, 1])."
        );
    } else {
        eprintln!(
            "error[DB-012]: database outcome: {} (native status {}; no automatic retry)",
            outcome.description(),
            outcome.exit_code()
        );
    }
    Ok(outcome.exit_code())
}

#[path = "mixed_broker.rs"]
mod mixed;
fn run_mixed(
    source: &Path,
    parent: &Path,
    text: &str,
    ca_path: &Path,
    secret_path: &Path,
) -> Result<i32> {
    let app =
        db::parse_mixed_application(text).map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let (_, raw) =
        crate::policy::discover_raw(parent)?.ok_or_else(|| fail("mixed manifest required"))?;
    let policy = parse_mixed_policy(&raw)?;
    if policy.lookup != app.lookup().name() || policy.insert != app.insert().name() {
        return Err(fail("mixed lookup/INSERT differs from explicit approval"));
    }
    let lookup = vec![bind_write_value(
        &app.lookup().parameters()[0].ty,
        app.lookup_arg(),
    )?];
    let literals = app
        .insert()
        .parameters()
        .iter()
        .zip(app.insert_literals())
        .map(|(p, v)| bind_write_value(&p.ty, v))
        .collect::<Result<Vec<_>>>()?;
    let stage = Stage::new(parent)?;
    let ca = stage.0.join("approved-ca");
    fs::write(&ca, snapshot(ca_path, 256 * 1024, false)?)
        .map_err(|_| fail("cannot stage mixed CA snapshot"))?;
    if digest(&ca)? != policy.ca_sha256 {
        return Err(fail("mixed CA digest mismatch"));
    }
    let approval = xeo_postgres::ApprovedReadInsert::new(
        policy.port,
        &policy.database,
        &policy.role,
        &ca,
        app.schema(),
        &policy.lookup,
        &policy.insert,
    )
    .map_err(|_| fail("invalid approved mixed endpoint or plans"))?;
    let mut bytes = snapshot(secret_path, 4098, true)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let password = Password::new(&bytes);
    for b in &mut bytes {
        unsafe { std::ptr::write_volatile(b, 0) }
    }
    let password = password.map_err(|_| fail("invalid mixed password secret"))?;
    let source_file = stage.0.join("source.input");
    fs::write(&source_file, text.as_bytes())
        .map_err(|_| fail("cannot stage mixed source identity"))?;
    let schema_file = stage.0.join("schema.input");
    fs::write(&schema_file, app.schema().snapshot_json())
        .map_err(|_| fail("cannot stage mixed schema identity"))?;
    let args_file = stage.0.join("arguments.input");
    fs::write(&args_file, app.canonical_arguments())
        .map_err(|_| fail("cannot stage mixed argument identity"))?;
    let projection = &app.lookup().projection()[0].ty;
    let target = &app.insert().parameters().last().unwrap().ty;
    // The exact source binds every fixed typed argument and calculation; the schema
    // binds their logical identities. No runtime value is assumed in the plan.
    let canonical=format!("xeo-db-broker-v6\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nlookup={}\ninsert={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\ncalculation={}\nprojection={}\ntarget={}\nprofile=serializable-mixed-native\n",policy.port,policy.database,policy.role,policy.ca_sha256,policy.lookup,policy.insert,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,app.calculation().name(),projection.name(),target.name());
    let plan_file = stage.0.join("plan");
    fs::write(&plan_file, canonical).map_err(|_| fail("cannot stage mixed plan"))?;
    let h = digest(&plan_file)?;
    let mut fp = [0; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
            .map_err(|_| fail("invalid mixed plan digest"))?;
    }
    let a = stage.0.join("child.S");
    let o = stage.0.join("child.o");
    let exe = stage.0.join("child");
    fs::write(&a, xeo_compiler::db_mixed_child::generate(&app, &fp))
        .map_err(|_| fail("cannot stage mixed child assembly"))?;
    tool(
        Command::new("as").arg("--64").arg("-o").arg(&o).arg(&a),
        "GNU assembler",
    )?;
    tool(
        Command::new("ld")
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
            .arg(&o),
        "GNU linker",
    )?;
    validate_elf(&exe)?;
    let mut child = ChildGuard(
        Command::new(&exe)
            .env_clear()
            .current_dir(&stage.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| fail("cannot start native mixed child"))?,
    );
    mixed::run(
        &mut child, &fp, &h, &approval, &password, &lookup, literals, projection, target,
    )
}
#[path = "ordered_broker.rs"]
mod ordered;
fn run_ordered(
    source: &Path,
    parent: &Path,
    text: &str,
    ca_path: &Path,
    secret_path: &Path,
) -> Result<i32> {
    run_ordered_profile(
        source,
        parent,
        text,
        ca_path,
        secret_path,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        false,
        None,
    )
}
fn run_ordered_profile(
    source: &Path,
    parent: &Path,
    text: &str,
    ca_path: &Path,
    secret_path: &Path,
    tenant: bool,
    outbox: bool,
    update: bool,
    version: bool,
    verified: bool,
    strict_row: bool,
    conservation: bool,
    checked: bool,
    input_path: Option<&Path>,
) -> Result<i32> {
    let input_profile = input_path.is_some();
    let nullable_record = input_profile
        && db::is_input_nullable_record_read_ordered_application(text)
            .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let record_read = nullable_record
        || input_profile
            && db::is_input_record_read_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let optional_read = input_profile
        && db::is_input_optional_read_ordered_application(text)
            .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let read_only = record_read
        || optional_read
        || input_profile
            && db::is_input_read_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let transfer = input_profile
        && db::is_input_relational_transfer_ordered_application(text)
            .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let input_row = transfer
        || input_profile
            && db::is_input_relational_row_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let relational = input_row
        || input_profile
            && db::is_input_relational_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let input_pair = (relational && !input_row)
        || input_profile
            && db::is_input_verified_pair_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let verified_input = input_row
        || input_pair
        || input_profile
            && db::is_input_verified_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let computed = verified_input
        || (input_profile
            && db::is_input_computed_ordered_application(text)
                .map_err(|d| d.render(&source.to_string_lossy(), text))?);
    let app = if nullable_record {
        db::parse_input_nullable_record_read_ordered_application(text)
    } else if record_read {
        db::parse_input_record_read_ordered_application(text)
    } else if optional_read {
        db::parse_input_optional_read_ordered_application(text)
    } else if read_only {
        db::parse_input_read_ordered_application(text)
    } else if transfer {
        db::parse_input_relational_transfer_ordered_application(text)
    } else if input_row {
        db::parse_input_relational_row_ordered_application(text)
    } else if relational {
        db::parse_input_relational_ordered_application(text)
    } else if input_pair {
        db::parse_input_verified_pair_ordered_application(text)
    } else if verified_input {
        db::parse_input_verified_ordered_application(text)
    } else if computed {
        db::parse_input_computed_ordered_application(text)
    } else if input_profile {
        db::parse_input_ordered_application(text)
    } else if checked {
        db::parse_checked_conservation_ordered_application(text)
    } else if conservation {
        db::parse_verified_conservation_ordered_application(text)
    } else if strict_row {
        db::parse_verified_row_ordered_application(text)
    } else if verified && version {
        db::parse_verified_version_ordered_application(text)
    } else if verified {
        db::parse_verified_ordered_application(text)
    } else if version {
        db::parse_version_ordered_application(text)
    } else if update {
        db::parse_update_ordered_application(text)
    } else if outbox {
        db::parse_outbox_ordered_application(text)
    } else if tenant {
        db::parse_tenant_ordered_application(text)
    } else {
        db::parse_ordered_application(text)
    }
    .map_err(|d| d.render(&source.to_string_lossy(), text))?;
    let (_, raw) =
        crate::policy::discover_raw(parent)?.ok_or_else(|| fail("ordered manifest required"))?;
    let policy = parse_ordered_policy_input_nullable_record_read_mode(
        &raw,
        tenant,
        outbox,
        update || input_row,
        version || input_row,
        verified || verified_input,
        strict_row,
        conservation,
        checked,
        input_profile,
        computed,
        input_pair,
        relational,
        input_row,
        transfer,
        read_only,
        optional_read,
        record_read,
        nullable_record,
    )?;
    if policy.steps.len() != app.steps().len()
        || policy
            .steps
            .iter()
            .zip(app.steps())
            .any(|((kind, name), s)| *kind != s.kind() || name != s.name())
    {
        return Err(fail("ordered step sequence differs from explicit approval"));
    }
    if policy.record_steps
        != (0..app.steps().len())
            .filter(|i| app.read_step_record(*i))
            .collect()
    {
        return Err(fail(
            "record read step shape differs from explicit approval",
        ));
    }
    if policy.optional_steps
        != (0..app.steps().len())
            .filter(|i| app.read_step_optional(*i))
            .collect()
    {
        return Err(fail(
            "optional read step cardinality differs from explicit approval",
        ));
    }
    if policy.inputs
        != app
            .inputs()
            .iter()
            .map(|p| (p.name.clone(), p.ty.name()))
            .collect::<Vec<_>>()
    {
        return Err(fail("input signature differs from explicit approval"));
    }
    if policy.native_input
        != app.native_input().map(|i| {
            let p = &app.inputs()[i];
            format!("{}:{}", p.name, p.ty.name())
        })
    {
        return Err(fail(
            "native input signature differs from explicit approval",
        ));
    }
    if policy.second_native_input
        != app.second_native_input().map(|i| {
            let p = &app.inputs()[i];
            format!("{}:{}", p.name, p.ty.name())
        })
    {
        return Err(fail(
            "second native input signature differs from explicit approval",
        ));
    }
    // All input fields are validated before staging, CA/password access,
    // native child construction or any database connection.
    let input_values = if let Some(path) = input_path {
        input_values::load(path, app.inputs())?
    } else {
        Vec::new()
    };
    let static_args = app
        .steps()
        .iter()
        .map(|step| {
            step.parameters()
                .iter()
                .zip(step.arguments())
                .map(|(p, a)| match a {
                    db::OrderedArgument::Literal(v) => bind_write_value(&p.ty, v).map(Some),
                    db::OrderedArgument::Slot(_) => Ok(None),
                    db::OrderedArgument::Input(i) => {
                        let v = input_values
                            .get(*i)
                            .ok_or_else(|| fail("missing typed input binding"))?;
                        if v.logical_type() != &p.ty {
                            return Err(fail("input exact binding type mismatch"));
                        }
                        TypedValue::new(&p.ty, v.value().clone())
                            .map(Some)
                            .map_err(|_| fail("invalid input binding"))
                    }
                    db::OrderedArgument::TenantAuthority => match &policy.identity {
                        OrderedIdentity::Tenant { uuid, .. } => {
                            TypedValue::new(&p.ty, Value::Uuid(*uuid))
                                .map(Some)
                                .map_err(|_| fail("invalid tenant authority bind type"))
                        }
                        _ => Err(fail("tenant marker requires separately approved tenant")),
                    },
                })
                .collect::<Result<Vec<_>>>()
        })
        .collect::<Result<Vec<_>>>()?;
    let native_input = app
        .native_input()
        .map(|i| {
            let v = &input_values[i];
            word(v.value()).ok_or_else(|| fail("invalid native input value"))
        })
        .transpose()?;
    let second_native_input = app
        .second_native_input()
        .map(|i| {
            word(input_values[i].value()).ok_or_else(|| fail("invalid second native input value"))
        })
        .transpose()?;
    let debit_key = app
        .input_debit()
        .map(|spec| {
            let v = &input_values[spec.key_input()];
            TypedValue::new(v.logical_type(), v.value().clone())
                .map_err(|_| fail("invalid debit key binding"))
        })
        .transpose()?;
    let transfer_keys = app
        .input_transfer()
        .map(|spec| {
            let [a, b] = spec.legs();
            let a = &input_values[a.key_input()];
            let b = &input_values[b.key_input()];
            if a.logical_type() != b.logical_type()
                || !matches!(a.value(), Value::Uuid(_))
                || !matches!(b.value(), Value::Uuid(_))
                || a.value() == b.value()
            {
                return Err(fail("transfer input row keys must be distinct"));
            }
            Ok([
                TypedValue::new(a.logical_type(), a.value().clone())
                    .map_err(|_| fail("invalid transfer key"))?,
                TypedValue::new(b.logical_type(), b.value().clone())
                    .map_err(|_| fail("invalid transfer key"))?,
            ])
        })
        .transpose()?;
    drop(input_values);
    let stage = Stage::new(parent)?;
    let ca = stage.0.join("approved-ca");
    fs::write(&ca, snapshot(ca_path, 256 * 1024, false)?)
        .map_err(|_| fail("cannot stage ordered CA snapshot"))?;
    if digest(&ca)? != policy.ca_sha256 {
        return Err(fail("ordered CA digest mismatch"));
    }
    let specs = policy
        .steps
        .iter()
        .map(|(k, n)| match k {
            db::OrderedKind::Lookup => xeo_postgres::StepSpec::Lookup(n),
            db::OrderedKind::Insert => xeo_postgres::StepSpec::Insert(n),
            db::OrderedKind::Enqueue => xeo_postgres::StepSpec::Enqueue(n),
            db::OrderedKind::Update => xeo_postgres::StepSpec::Update(n),
        })
        .collect::<Vec<_>>();
    let approval = match &policy.identity {
        OrderedIdentity::Role(role) if nullable_record => {
            ordered::Approval::InputNullableRecordRead(
                xeo_postgres::ApprovedReadPlan::with_nullable_records(
                    policy.port,
                    &policy.database,
                    role,
                    &ca,
                    app.schema(),
                    &policy
                        .steps
                        .iter()
                        .enumerate()
                        .map(|(i, (_, n))| {
                            if policy.record_steps.contains(&i) {
                                xeo_postgres::ReadStepSpec::NullableRecord(n)
                            } else {
                                xeo_postgres::ReadStepSpec::Required(n)
                            }
                        })
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| fail("invalid approved nullable record read endpoint or plans"))?,
            )
        }
        OrderedIdentity::Role(role) if record_read => ordered::Approval::InputRecordRead(
            xeo_postgres::ApprovedReadPlan::with_records(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &policy
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(i, (_, n))| {
                        if policy.record_steps.contains(&i) {
                            xeo_postgres::ReadStepSpec::Record(n)
                        } else {
                            xeo_postgres::ReadStepSpec::Required(n)
                        }
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| fail("invalid approved record read endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if optional_read => ordered::Approval::InputOptionalRead(
            xeo_postgres::ApprovedReadPlan::with_cardinality(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &policy
                    .steps
                    .iter()
                    .enumerate()
                    .map(|(i, (_, n))| {
                        if policy.optional_steps.contains(&i) {
                            xeo_postgres::ReadStepSpec::Optional(n)
                        } else {
                            xeo_postgres::ReadStepSpec::Required(n)
                        }
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| fail("invalid approved optional read endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if read_only => ordered::Approval::InputRead(
            xeo_postgres::ApprovedReadPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &policy
                    .steps
                    .iter()
                    .map(|(_, n)| n.as_str())
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| fail("invalid approved read-only endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if transfer => ordered::Approval::InputRelationalTransfer(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved input endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if input_row => ordered::Approval::InputRelationalRow(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved input endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if relational => ordered::Approval::InputRelational(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved input endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if input_pair => ordered::Approval::InputVerifiedPair(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved input endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if verified_input => ordered::Approval::InputVerified(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved input endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if input_profile => ordered::Approval::Input(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved input endpoint or plans"))?,
            computed,
        ),
        OrderedIdentity::Role(role) if checked => ordered::Approval::CheckedConservation(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved verified version endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if conservation => ordered::Approval::VerifiedConservation(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved verified version endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if strict_row => ordered::Approval::VerifiedRow(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved verified version endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if verified && version => ordered::Approval::VerifiedVersion(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved verified version endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if verified => ordered::Approval::Verified(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved verified endpoint or plans"))?,
            app.is_verified_pair(),
        ),
        OrderedIdentity::Role(role) if update => ordered::Approval::Update(
            xeo_postgres::ApprovedUpdatePlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved update endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) if outbox => ordered::Approval::Outbox(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved outbox endpoint or plans"))?,
        ),
        OrderedIdentity::Role(role) => ordered::Approval::Ordinary(
            xeo_postgres::ApprovedTransactionPlan::new(
                policy.port,
                &policy.database,
                role,
                &ca,
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved ordered endpoint or plans"))?,
        ),
        OrderedIdentity::Tenant { uuid, .. } => ordered::Approval::Tenant(
            xeo_postgres::ApprovedTenantPlan::new(
                policy.port,
                &policy.database,
                &ca,
                &xeo_postgres::AuthorizedTenant::new(*uuid),
                app.schema(),
                &specs,
            )
            .map_err(|_| fail("invalid approved tenant endpoint or plans"))?,
        ),
    };
    let mut bytes = snapshot(secret_path, 4098, true)?;
    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    let password = Password::new(&bytes);
    for b in &mut bytes {
        unsafe { std::ptr::write_volatile(b, 0) }
    }
    let password = password.map_err(|_| fail("invalid ordered password secret"))?;
    let source_file = stage.0.join("source.input");
    fs::write(&source_file, text.as_bytes())
        .map_err(|_| fail("cannot stage ordered source identity"))?;
    let schema_file = stage.0.join("schema.input");
    fs::write(&schema_file, app.schema().snapshot_json())
        .map_err(|_| fail("cannot stage ordered schema identity"))?;
    let args_file = stage.0.join("arguments.input");
    fs::write(&args_file, app.canonical_arguments())
        .map_err(|_| fail("cannot stage ordered argument identity"))?;
    let steps = policy
        .steps
        .iter()
        .enumerate()
        .map(|(i, (k, n))| {
            format!(
                "{}:{n}",
                match k {
                    db::OrderedKind::Lookup =>
                        if policy.record_steps.contains(&i) {
                            if nullable_record {
                                "nullable_record"
                            } else {
                                "record"
                            }
                        } else if policy.optional_steps.contains(&i) {
                            "optional"
                        } else if read_only {
                            "read"
                        } else {
                            "lookup"
                        },
                    db::OrderedKind::Insert => "insert",
                    db::OrderedKind::Enqueue => "enqueue",
                    db::OrderedKind::Update => "update",
                }
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let proof_sha = if verified || verified_input {
        let proof = super::verified_plan_evidence(&app, &digest(&source_file)?)?;
        let file = stage.0.join("calculation.proofs");
        fs::write(&file, proof).map_err(|_| fail("cannot stage checked calculation evidence"))?;
        Some(digest(&file)?)
    } else {
        None
    };
    let canonical=match &policy.identity{
        OrderedIdentity::Role(role) if nullable_record=>format!("xeo-db-broker-v28\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=repeatable-read-input-nullable-record-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if record_read=>format!("xeo-db-broker-v27\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=repeatable-read-input-record-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if optional_read=>format!("xeo-db-broker-v26\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=repeatable-read-input-optional-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if read_only=>format!("xeo-db-broker-v25\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=repeatable-read-input-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if transfer=>format!("xeo-db-broker-v24\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nnative_input={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-input-relational-transfer-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),policy.native_input.as_deref().expect("checked native input signature"),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified input evidence")),
        OrderedIdentity::Role(role) if input_row=>format!("xeo-db-broker-v23\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nnative_input={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-input-relational-row-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),policy.native_input.as_deref().expect("checked native input signature"),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified input evidence")),
        OrderedIdentity::Role(role) if relational=>format!("xeo-db-broker-v22\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nnative_inputs={},{}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-input-relational-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),policy.native_input.as_deref().expect("checked native input signature"),policy.second_native_input.as_deref().expect("checked second native input signature"),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified input evidence")),
        OrderedIdentity::Role(role) if input_pair=>format!("xeo-db-broker-v21\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nnative_inputs={},{}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-input-verified-pair-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),policy.native_input.as_deref().expect("checked native input signature"),policy.second_native_input.as_deref().expect("checked second native input signature"),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified input evidence")),
        OrderedIdentity::Role(role) if verified_input=>format!("xeo-db-broker-v20\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nnative_input={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-input-verified-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),policy.native_input.as_deref().expect("checked native input signature"),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified input evidence")),
        OrderedIdentity::Role(role) if computed=>format!("xeo-db-broker-v19\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nnative_input={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-input-computed-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),policy.native_input.as_deref().expect("checked native input signature"),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if input_profile=>format!("xeo-db-broker-v18\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\ninputs={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-input-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,policy.inputs.iter().map(|(n,t)|format!("{n}:{t}")).collect::<Vec<_>>().join(","),digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if app.is_checked_conservation()=>format!("xeo-db-broker-v17\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-verified-conservation-checked-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified evidence")),
        OrderedIdentity::Role(role) if app.is_verified_conservation()=>format!("xeo-db-broker-v16\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-verified-conservation-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified evidence")),
        OrderedIdentity::Role(role) if app.is_verified_row()=>format!("xeo-db-broker-v15\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-verified-row-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified evidence")),
        OrderedIdentity::Role(role) if app.is_verified_version()=>format!("xeo-db-broker-v14\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-verified-version-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified evidence")),
        OrderedIdentity::Role(role) if app.is_verified_pair()=>format!("xeo-db-broker-v13\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-verified-pair-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified evidence")),
        OrderedIdentity::Role(role) if verified=>format!("xeo-db-broker-v12\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nproof_sha256={}\nprofile=serializable-verified-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?,proof_sha.as_deref().expect("verified evidence")),
        OrderedIdentity::Role(role) if version=>format!("xeo-db-broker-v11\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-version-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if update=>format!("xeo-db-broker-v10\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-update-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role) if outbox=>format!("xeo-db-broker-v9\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-outbox-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Role(role)=>format!("xeo-db-broker-v7\nhost=127.0.0.1\nport={}\ndatabase={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-ordered-native\n",policy.port,policy.database,role,policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?),
        OrderedIdentity::Tenant{uuid,canonical}=>format!("xeo-db-broker-v8\nhost=127.0.0.1\nport={}\ndatabase={}\ntenant_id={}\nrole={}\nca_sha256={}\nsteps={}\nsource_sha256={}\nschema_sha256={}\narguments_sha256={}\nprofile=serializable-tenant-native\n",policy.port,policy.database,canonical,xeo_postgres::AuthorizedTenant::new(*uuid).role_name(),policy.ca_sha256,steps,digest(&source_file)?,digest(&schema_file)?,digest(&args_file)?)
    };
    let plan_file = stage.0.join("plan");
    fs::write(&plan_file, canonical).map_err(|_| fail("cannot stage ordered plan"))?;
    let h = digest(&plan_file)?;
    if let Some(proof) = proof_sha.as_ref() {
        eprintln!("Verified native calculations: proof evidence SHA-256 {proof}; plan SHA-256 {h}; typed IR only, not a live database or native compiler correctness proof.");
    }

    let mut fp = [0; 32];
    for (i, b) in fp.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16)
            .map_err(|_| fail("invalid ordered plan digest"))?
    }
    let a = stage.0.join("child.S");
    let o = stage.0.join("child.o");
    let exe = stage.0.join("child");
    fs::write(&a, xeo_compiler::db_ordered_child::generate(&app, &fp))
        .map_err(|_| fail("cannot stage ordered child assembly"))?;
    tool(
        Command::new("as").arg("--64").arg("-o").arg(&o).arg(&a),
        "GNU assembler",
    )?;
    tool(
        Command::new("ld")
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
            .arg(&o),
        "GNU linker",
    )?;
    validate_elf(&exe)?;
    let mut child = ChildGuard(
        Command::new(&exe)
            .env_clear()
            .current_dir(&stage.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| fail("cannot start native ordered child"))?,
    );
    ordered::run(
        &mut child,
        &fp,
        &h,
        &approval,
        &password,
        &app,
        static_args,
        native_input,
        second_native_input,
        debit_key,
        transfer_keys,
    )
}
#[cfg(test)]
mod tests {
    #[test]
    fn native_tenant_manifest_has_no_role_override_and_exact_uuid() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.tenant_plan]\nport=55433\ndatabase=\"fixture\"\nca_sha256=\"{}\"\ntenant_id=\"01234567-89ab-cdef-0123-456789abcdef\"\nsteps=[\"lookup:invoice\",\"insert:add\",\"lookup:invoice\"]\n","a".repeat(64));
        let p = super::parse_ordered_policy_for(base.as_bytes(), true).unwrap();
        let super::OrderedIdentity::Tenant { uuid, canonical } = p.identity else {
            panic!("wrong identity")
        };
        assert_eq!(canonical, "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(
            uuid,
            [
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ]
        );
        assert!(super::parse_ordered_policy_for(base.as_bytes(), false).is_err());
        for bad in [
            base.replace("[database.tenant_plan]", "[database.plan]"),
            base.replace("tenant_id=", "role="),
            format!("{base}role=\"writer\"\n"),
            base.replace("89ab", "89AB"),
            base.replace("01234567-89ab", "0123456789ab"),
            base.replace("abcdef\"", "abcdeX\""),
            base.replace("tenant_id=\"", "tenant_id="),
            base.replace("insert:add", "lookup:add"),
            format!("{base}[network]\nallow=true\n"),
            format!("{base}[database.primary]\nquery=\"other\"\n"),
            format!("{base}tenant_id=\"01234567-89ab-cdef-0123-456789abcdef\"\n"),
        ] {
            assert!(
                super::parse_ordered_policy_for(bad.as_bytes(), true).is_err(),
                "accepted {bad}"
            )
        }
    }

    #[test]
    fn ordered_policy_exact_bounded_repeated_sequence() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"lookup:rate\", \"lookup:rate\", \"insert:invoice\"]\n","a".repeat(64));
        let p = super::parse_ordered_policy(base.as_bytes()).unwrap();
        assert_eq!(p.steps.len(), 3);
        assert_eq!(p.steps[0], p.steps[1]);
        assert_eq!(p.steps[2].0, db::OrderedKind::Insert);
        for bad in [
            base.replace("[database.plan]", "[database.mixed]"),
            base.replace("default=\"deny\"", "default=\"allow\""),
            base.replace("port=55433", "port=055433"),
            base.replace("insert:invoice", "lookup:invoice"),
            base.replace("insert:invoice", "delete:invoice"),
            base.replace("lookup:rate", "lookup:rate!"),
            base.replace("\", \"insert:invoice\"", "\", \"insert:invoice\", "),
            format!("{base}[database.primary]\nquery=\"x\"\n"),
            format!("{base}steps=[\"lookup:a\",\"insert:b\"]\n"),
        ] {
            assert!(
                super::parse_ordered_policy(bad.as_bytes()).is_err(),
                "accepted {bad}"
            );
        }
        let repeated = format!("steps=[{}]", vec!["\"lookup:rate\""; 17].join(","));
        let bad = base
            .lines()
            .filter(|l| !l.starts_with("steps="))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n"
            + &repeated;
        assert!(super::parse_ordered_policy(bad.as_bytes()).is_err());
    }

    #[test]
    fn mixed_policy_rejects_other_or_mixed_authority() {
        let p=format!("[security]\ndefault=\"deny\"\n[database.mixed]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nlookup=\"obtain_rate\"\ninsert=\"add_invoice\"\n","a".repeat(64));
        let ok = super::parse_mixed_policy(p.as_bytes()).unwrap();
        assert_eq!(ok.lookup, "obtain_rate");
        assert_eq!(ok.insert, "add_invoice");
        for bad in [
            p.replace("[database.mixed]", "[database.writer]"),
            p.replace("port=55433", "port=055433"),
            p.replace("add_invoice", "obtain_rate"),
            p.replace("default=\"deny\"", "default=\"allow\""),
            format!("{p}[console]\nstdout=true\n"),
            format!("{p}[database.primary]\nquery=\"x\"\n"),
            format!("{p}lookup=\"x\"\n"),
        ] {
            assert!(super::parse_mixed_policy(bad.as_bytes()).is_err());
        }
    }

    use super::*;
    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
    #[test]
    fn exact_deny_database_manifest() {
        let valid=format!("[security]\ndefault=\"deny\"\n[database.primary]\nport=55433\ndatabase=\"sample\"\nrole=\"reader\"\nca_sha256=\"{HASH}\"\nquery=\"find\"");
        assert_eq!(parse_policy(valid.as_bytes()).unwrap().port, 55433);
        for text in [
            valid.replace("deny", "allow"),
            valid.replace("55433", "055433"),
            valid.replace("55433", "0"),
            valid.replace("55433", "65536"),
            valid.replace("query=\"find\"", "query=\"find;DROP\""),
            valid.replace(HASH, "ABC"),
            format!("{valid}\nquery=\"other\""),
            format!("{valid}\n[console]\nstdout=true"),
            format!("{valid}\n[database.primary]"),
            valid.replace("role=\"reader\"", "host=\"localhost\""),
            valid.replace("role=\"reader\"", ""),
        ] {
            assert!(parse_policy(text.as_bytes()).is_err());
        }
    }
    #[test]
    fn malformed_child_request_is_rejected_before_db_dispatch() {
        // Test-only malicious stand-in; no actual SQL/DB path reached.
        for script in [
            "printf malformed",
            "printf '0000000000000000000000000000000000000000000000000'",
        ] {
            let mut child = ChildGuard(
                Command::new("sh")
                    .args(["-c", script])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            assert!(request_from(&mut child, &[0; db_child::REQUEST_BYTES]).is_err());
        }
    }
    #[test]
    fn exact_writer_manifest_order_and_authority() {
        let valid=format!("[security]\ndefault=\"deny\"\n[database.writer]\nport=55433\ndatabase=\"sample\"\nrole=\"writer\"\nca_sha256=\"{HASH}\"\nfirst=\"a\"\nsecond=\"b\"");
        let p = parse_writer_policy(valid.as_bytes()).unwrap();
        assert_eq!((p.first.as_str(), p.second.as_str()), ("a", "b"));
        assert!(parse_policy(valid.as_bytes()).is_err());
        for text in [
            valid.replace("deny", "allow"),
            valid.replace("55433", "055433"),
            valid.replace("55433", "0"),
            valid.replace("second=\"b\"", "second=\"a\""),
            valid.replace("second=\"b\"", "query=\"b\""),
            valid.replace("first=\"a\"", "first=\"a;DROP\""),
            valid.replace(HASH, "ABC"),
            valid.replace("[database.writer]", "[database.primary]"),
            format!("{valid}\nsecond=\"c\""),
            format!("{valid}\n[console]\nstdout=true"),
            format!("{valid}\n[database.primary]\nquery=\"read\""),
            format!("{valid}\n[database.writer]"),
        ] {
            assert!(parse_writer_policy(text.as_bytes()).is_err());
        }
    }
    #[test]
    fn write_receipt_failure_does_not_change_actual_outcome() {
        use db_write_child::Outcome as O;
        use xeo_postgres::{Error, WriteReason};
        for (e, want) in [
            (WriteError::Approval, O::NoDispatch),
            (
                WriteError::Preflight {
                    stage: WriteStage::Second,
                    error: Error::ParameterType,
                },
                O::NoDispatch,
            ),
            (WriteError::Connect(Error::Connect), O::NoDispatch),
            (WriteError::Begin, O::BeginFailed),
            (
                WriteError::Statement {
                    stage: WriteStage::First,
                    reason: WriteReason::Unique,
                },
                O::FirstRolledBack,
            ),
            (
                WriteError::Statement {
                    stage: WriteStage::Second,
                    reason: WriteReason::ForeignKey,
                },
                O::SecondRolledBack,
            ),
            (
                WriteError::RollbackFailed {
                    stage: WriteStage::Second,
                },
                O::RollbackUnconfirmed,
            ),
            (WriteError::CommitUnknown, O::CommitUnknown),
        ] {
            assert_eq!(write_outcome(e), want);
        }
        for outcome in [
            O::Committed,
            O::NoDispatch,
            O::BeginFailed,
            O::FirstRolledBack,
            O::SecondRolledBack,
            O::RollbackUnconfirmed,
            O::CommitUnknown,
        ] {
            assert!(receipt_failure(outcome, Ok(outcome.exit_code())).is_none());
            for result in [Ok(81), Err("pipe failed".into())] {
                let msg = receipt_failure(outcome, result).unwrap();
                assert!(msg.contains(outcome.description()));
                assert!(msg.contains("do not retry automatically"));
                if matches!(outcome, O::Committed | O::CommitUnknown) {
                    assert!(!msg.contains("rollback"));
                }
            }
        }
        // Malformed write request is rejected before any dispatch, including
        // a complete but wrong digest and trailing bytes.
        for script in [
            "printf 'XEOQ0003'",
            "printf '0000000000000000000000000000000000000000'",
            "printf '00000000000000000000000000000000000000000'",
        ] {
            let mut child = ChildGuard(
                Command::new("sh")
                    .args(["-c", script])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            assert!(request_from(&mut child, &db_write_child::request(&[0; 32])).is_err());
        }
    }
    #[test]
    fn rollback_reason_closed_mapping_and_receipt_cannot_override_database_outcome() {
        use db_rollback_child::Reason as R;
        use db_write_child::Outcome as O;
        for (why, tag) in [
            (WriteReason::Unique, R::Unique),
            (WriteReason::ForeignKey, R::ForeignKey),
            (WriteReason::Check, R::Check),
            (WriteReason::NotNull, R::NotNull),
            (WriteReason::PermissionDenied, R::PermissionDenied),
            (WriteReason::Other, R::Other),
            (WriteReason::AffectedRows, R::AffectedRows),
        ] {
            for (stage, outcome) in [
                (WriteStage::First, O::FirstRolledBack),
                (WriteStage::Second, O::SecondRolledBack),
            ] {
                let e = WriteError::Statement { stage, reason: why };
                assert_eq!(write_outcome(e), outcome);
                assert_eq!(rollback_reason(e), Some(tag));
                for code in [outcome.exit_code(), 70, 90] {
                    assert_eq!(
                        checked_rollback_receipt(outcome, Some(tag), Ok(code)),
                        Ok(code)
                    );
                }
                for invalid in [0, 81, 88] {
                    let msg =
                        checked_rollback_receipt(outcome, Some(tag), Ok(invalid)).unwrap_err();
                    assert!(
                        msg.contains(outcome.description())
                            && msg.contains(tag.name())
                            && msg.contains("do not retry automatically")
                    );
                }
                assert!(
                    checked_rollback_receipt(outcome, Some(tag), Err("lost".into()))
                        .unwrap_err()
                        .contains("rollback confirmed")
                );
            }
        }
        for (error, outcome) in [
            (WriteError::Approval, O::NoDispatch),
            (WriteError::Begin, O::BeginFailed),
            (
                WriteError::RollbackFailed {
                    stage: WriteStage::Second,
                },
                O::RollbackUnconfirmed,
            ),
            (WriteError::CommitUnknown, O::CommitUnknown),
        ] {
            assert_eq!(rollback_reason(error), None);
            assert_eq!(write_outcome(error), outcome);
            assert_eq!(
                checked_rollback_receipt(outcome, None, Ok(outcome.exit_code())),
                Ok(outcome.exit_code())
            );
            for invalid in [70, 90] {
                assert!(checked_rollback_receipt(outcome, None, Ok(invalid))
                    .unwrap_err()
                    .contains(outcome.description()));
            }
        }
        assert_eq!(checked_rollback_receipt(O::Committed, None, Ok(0)), Ok(0));
        assert!(checked_rollback_receipt(O::Committed, None, Ok(90))
            .unwrap_err()
            .contains("confirmed committed"));
        assert!(
            checked_rollback_receipt(O::CommitUnknown, None, Err("lost".into()))
                .unwrap_err()
                .contains("commit outcome unknown")
        );
    }
}

#[cfg(test)]
mod outbox_policy_tests {
    use super::*;
    #[test]
    fn exact_outbox_manifest_never_downgrades() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.outbox_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"enqueue:publish_invoice\"]\n","a".repeat(64));
        let p = parse_ordered_policy_profile(base.as_bytes(), false, true).unwrap();
        assert_eq!(
            p.steps,
            vec![
                (db::OrderedKind::Insert, "add_invoice".into()),
                (db::OrderedKind::Enqueue, "publish_invoice".into())
            ]
        );
        assert!(parse_ordered_policy_profile(base.as_bytes(), false, false).is_err());
        assert!(parse_ordered_policy_profile(base.as_bytes(), true, false).is_err());
        assert!(parse_ordered_policy_profile(base.as_bytes(), true, true).is_err());
        for bad in [
            base.replace("[database.outbox_plan]", "[database.plan]"),
            base.replace("[database.outbox_plan]", "[database.tenant_plan]"),
            base.replace("insert:add_invoice", "lookup:obtain_invoice"),
            base.replace("enqueue:publish_invoice", "insert:publish_invoice"),
            base.replace(
                "\"insert:add_invoice\",\"enqueue:publish_invoice\"",
                "\"enqueue:publish_invoice\",\"insert:add_invoice\"",
            ),
            base.replace(
                "\"enqueue:publish_invoice\"",
                "\"enqueue:publish_invoice\",\"enqueue:publish_invoice\"",
            ),
            format!("{base}tenant_id=\"01234567-89ab-cdef-0123-456789abcdef\""),
            format!("{base}[database.dispatcher]\nrole=\"dispatch\""),
        ] {
            assert!(
                parse_ordered_policy_profile(bad.as_bytes(), false, true).is_err(),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod update_policy_tests {
    use super::*;
    #[test]
    fn exact_update_manifest_and_no_profile_downgrade() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.update_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"updater\"\nca_sha256=\"{}\"\nsteps=[\"lookup:obtain_invoice\",\"update:revise_invoice\"]\n","a".repeat(64));
        let p = parse_ordered_policy_modes(base.as_bytes(), false, false, true).unwrap();
        assert_eq!(
            p.steps,
            vec![
                (db::OrderedKind::Lookup, "obtain_invoice".into()),
                (db::OrderedKind::Update, "revise_invoice".into())
            ]
        );
        for (tenant, outbox) in [(false, false), (true, false), (false, true)] {
            assert!(parse_ordered_policy_modes(base.as_bytes(), tenant, outbox, false).is_err());
        }
        for bad in [
            base.replace("[database.update_plan]", "[database.plan]"),
            base.replace("[database.update_plan]", "[database.outbox_plan]"),
            base.replace("[database.update_plan]", "[database.tenant_plan]"),
            base.replace("lookup:obtain_invoice", "update:revise_number"),
            base.replace("update:revise_invoice", "insert:add_invoice"),
            base.replace("lookup:obtain_invoice", "enqueue:publish_invoice"),
            format!("{base}tenant_id=\"01234567-89ab-cdef-0123-456789abcdef\""),
            format!("{base}[database.outbox_plan]\nrole=\"other\""),
        ] {
            assert!(
                parse_ordered_policy_modes(bad.as_bytes(), false, false, true).is_err(),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod version_policy_tests {
    use super::*;
    #[test]
    fn exact_version_manifest_no_update_fallback() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.version_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"updater\"\nca_sha256=\"{}\"\nsteps=[\"lookup:obtain_version\",\"update:revise_invoice\"]\n","a".repeat(64));
        let p = parse_ordered_policy_version(base.as_bytes(), false, false, true, true).unwrap();
        assert_eq!(
            p.steps,
            vec![
                (db::OrderedKind::Lookup, "obtain_version".into()),
                (db::OrderedKind::Update, "revise_invoice".into())
            ]
        );
        assert!(parse_ordered_policy_modes(base.as_bytes(), false, false, true).is_err());
        for bad in [
            base.replace("[database.version_plan]", "[database.update_plan]"),
            base.replace("lookup:obtain_version", "update:revise_invoice"),
            base.replace("update:revise_invoice", "insert:add_audit"),
            format!("{base}[database.update_plan]\nrole=\"other\""),
        ] {
            assert!(
                parse_ordered_policy_version(bad.as_bytes(), false, false, true, true).is_err()
            );
        }
    }
}

#[cfg(test)]
mod verified_policy_tests {
    use super::*;
    #[test]
    fn verified_manifest_is_distinct_and_closed() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.verified_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_rate\",\"insert:add_invoice\"]\n","a".repeat(64));
        assert!(
            parse_ordered_policy_verified(base.as_bytes(), false, false, false, false, true)
                .is_ok()
        );
        assert!(parse_ordered_policy_version(base.as_bytes(), false, false, false, false).is_err());
        for bad in [
            base.replace("[database.verified_plan]", "[database.plan]"),
            base.replace("lookup:obtain_rate", "update:revise_invoice"),
            format!("{base}[database.plan]\nrole=\"other\""),
        ] {
            assert!(parse_ordered_policy_verified(
                bad.as_bytes(),
                false,
                false,
                false,
                false,
                true
            )
            .is_err());
        }
    }
}

#[cfg(test)]
mod verified_version_policy_tests {
    use super::*;
    #[test]
    fn verified_version_policy_separate_grant() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.verified_version_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_audit\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"update:revise_invoice\",\"lookup:obtain_version\"]\n","a".repeat(64));
        assert!(
            parse_ordered_policy_verified(base.as_bytes(), false, false, true, true, true).is_ok()
        );
        for (update, version, verified) in [
            (true, true, false),
            (false, false, true),
            (true, false, false),
        ] {
            assert!(parse_ordered_policy_verified(
                base.as_bytes(),
                false,
                false,
                update,
                version,
                verified
            )
            .is_err());
        }
        for bad in [
            base.replace(
                "[database.verified_version_plan]",
                "[database.version_plan]",
            ),
            base.replace("update:revise_invoice", "insert:add_audit"),
            format!("{base}[database.verified_plan]\nrole=\"other\""),
        ] {
            assert!(
                parse_ordered_policy_verified(bad.as_bytes(), false, false, true, true, true)
                    .is_err()
            );
        }
    }
}

#[cfg(test)]
mod verified_row_policy_tests {
    use super::*;
    #[test]
    fn strict_row_separate_explicit_grant() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.verified_row_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_audit\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"update:revise_invoice\",\"lookup:obtain_version\"]\n","a".repeat(64));
        assert!(
            parse_ordered_policy_row(base.as_bytes(), false, false, true, true, true, true).is_ok()
        );
        assert!(
            parse_ordered_policy_verified(base.as_bytes(), false, false, true, true, true).is_err()
        );
        for bad in [
            base.replace(
                "[database.verified_row_plan]",
                "[database.verified_version_plan]",
            ),
            base.replace("update:revise_invoice", "insert:add_audit"),
            format!("{base}[database.version_plan]\nrole=\"other\""),
        ] {
            assert!(
                parse_ordered_policy_row(bad.as_bytes(), false, false, true, true, true, true)
                    .is_err()
            );
        }
    }
}

#[cfg(test)]
mod conservation_policy_tests {
    use super::*;
    #[test]
    fn conservation_separate_exact_grant() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.verified_conservation_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_audit\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"update:revise_invoice\",\"update:revise_invoice\"]\n","a".repeat(64));
        assert!(parse_ordered_policy_conservation(
            base.as_bytes(),
            false,
            false,
            true,
            true,
            true,
            true,
            true
        )
        .is_ok());
        assert!(
            parse_ordered_policy_row(base.as_bytes(), false, false, true, true, true, true)
                .is_err()
        );
        for bad in [
            base.replace(
                "[database.verified_conservation_plan]",
                "[database.verified_row_plan]",
            ),
            format!("{base}[database.verified_row_plan]\nrole=\"other\""),
        ] {
            assert!(parse_ordered_policy_conservation(
                bad.as_bytes(),
                false,
                false,
                true,
                true,
                true,
                true,
                true
            )
            .is_err());
        }
    }
}

#[cfg(test)]
mod checked_conservation_policy_tests {
    use super::*;
    #[test]
    fn checked_conservation_separate_exact_grant() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.verified_conservation_checked_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_audit\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"update:revise_invoice\",\"update:revise_invoice\",\"lookup:obtain_invoice\",\"lookup:obtain_invoice\"]\n","a".repeat(64));
        assert!(parse_ordered_policy_checked(
            base.as_bytes(),
            false,
            false,
            true,
            true,
            true,
            true,
            true,
            true
        )
        .is_ok());
        assert!(parse_ordered_policy_conservation(
            base.as_bytes(),
            false,
            false,
            true,
            true,
            true,
            true,
            true
        )
        .is_err());
        assert!(parse_ordered_policy_checked(
            base.replace(
                "[database.verified_conservation_checked_plan]",
                "[database.verified_conservation_plan]"
            )
            .as_bytes(),
            false,
            false,
            true,
            true,
            true,
            true,
            true,
            true
        )
        .is_err());
    }
}

#[cfg(test)]
mod typed_input_policy_tests {
    use super::*;
    #[test]
    fn input_manifest_exact_signature_separate_grant() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_invoice\",\"insert:add_audit\"]\ninputs=[\"invoice:InvoiceId\",\"audit:AuditId\",\"amount:UInt64\"]\n","a".repeat(64));
        let p = parse_ordered_policy_input(
            base.as_bytes(),
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            true,
        )
        .unwrap();
        assert_eq!(
            p.inputs,
            [
                ("invoice".into(), "InvoiceId".into()),
                ("audit".into(), "AuditId".into()),
                ("amount".into(), "UInt64".into())
            ]
        );
        assert!(parse_ordered_policy_checked(
            base.as_bytes(),
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false
        )
        .is_err());
        for bad in [
            base.replace("[database.input_plan]", "[database.plan]"),
            base.replace("audit:AuditId", "invoice:AuditId"),
            base.replace("amount:UInt64", "amount:Optional<UInt64>"),
            base.replace("lookup:obtain_invoice", "insert:add_invoice"),
            format!("{base}[database.plan]\nrole=\"other\""),
        ] {
            assert!(parse_ordered_policy_input(
                bad.as_bytes(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true
            )
            .is_err());
        }
    }
}

#[cfg(test)]
mod computed_input_policy_tests {
    use super::*;
    #[test]
    fn computed_input_requires_exact_native_signature_and_separate_grant() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_computed_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_invoice\",\"insert:add_audit\"]\ninputs=[\"invoice:InvoiceId\",\"amount:UInt64\"]\nnative_input=\"amount:UInt64\"\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true,
                true,
            )
        };
        assert_eq!(
            parse(&base).unwrap().native_input.as_deref(),
            Some("amount:UInt64")
        );
        for bad in [
            base.replace("[database.input_computed_plan]", "[database.input_plan]"),
            base.replace(
                "native_input=\"amount:UInt64\"",
                "native_input=\"amount:UInt8\"",
            ),
            base.replace("native_input=\"amount:UInt64\"", ""),
            format!("{base}native_input=\"amount:UInt64\"\n"),
        ] {
            assert!(parse(&bad).is_err());
        }
    }
}

#[cfg(test)]
mod verified_input_policy_tests {
    use super::*;
    #[test]
    fn verified_input_manifest_is_separate_from_computed() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_verified_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_invoice\",\"insert:add_audit\"]\ninputs=[\"invoice:InvoiceId\",\"amount:UInt64\"]\nnative_input=\"amount:UInt64\"\n","a".repeat(64));
        assert!(parse_ordered_policy_input_mode(
            base.as_bytes(),
            false,
            false,
            false,
            false,
            true,
            false,
            false,
            false,
            true,
            true
        )
        .is_ok());
        assert!(parse_ordered_policy_input_mode(
            base.as_bytes(),
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            true,
            true
        )
        .is_err());
        let other = base.replace(
            "[database.input_verified_plan]",
            "[database.input_computed_plan]",
        );
        assert!(parse_ordered_policy_input_mode(
            other.as_bytes(),
            false,
            false,
            false,
            false,
            true,
            false,
            false,
            false,
            true,
            true
        )
        .is_err());
    }
}

#[cfg(test)]
mod verified_pair_input_policy_tests {
    use super::*;
    #[test]
    fn verified_pair_input_exact_distinct_manifest_signatures() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_verified_pair_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_invoice\",\"insert:add_audit\"]\ninputs=[\"invoice:InvoiceId\",\"amount:UInt64\",\"surcharge:UInt64\"]\nnative_inputs=[\"amount:UInt64\",\"surcharge:UInt64\"]\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_pair_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                true,
                true,
                true,
            )
        };
        let p = parse(&base).unwrap();
        assert_eq!(p.native_input.as_deref(), Some("amount:UInt64"));
        assert_eq!(p.second_native_input.as_deref(), Some("surcharge:UInt64"));
        for bad in [
            base.replace(
                "[database.input_verified_pair_plan]",
                "[database.input_verified_plan]",
            ),
            base.replace(
                "native_inputs=[\"amount:UInt64\",\"surcharge:UInt64\"]",
                "native_inputs=[\"amount:UInt64\",\"amount:UInt64\"]",
            ),
            base.replace(
                "native_inputs=[\"amount:UInt64\",\"surcharge:UInt64\"]",
                "native_inputs=[\"amount:UInt64\"]",
            ),
            base.replace(
                "native_inputs=[\"amount:UInt64\",\"surcharge:UInt64\"]",
                "native_inputs=[\"amount:UInt64\",\"surcharge:UInt8\"]",
            ),
        ] {
            assert!(parse(&bad).is_err());
        }
    }
}

#[cfg(test)]
mod relational_input_policy_tests {
    use super::*;
    #[test]
    fn relational_input_requires_independent_manifest() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_relational_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_invoice\",\"lookup:obtain_invoice\",\"insert:add_audit\"]\ninputs=[\"invoice:InvoiceId\",\"amount:UInt64\",\"surcharge:UInt64\"]\nnative_inputs=[\"amount:UInt64\",\"surcharge:UInt64\"]\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_relational_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                true,
                true,
                true,
                true,
            )
        };
        assert!(parse(&base).is_ok());
        assert!(parse(&base.replace(
            "[database.input_relational_plan]",
            "[database.input_verified_pair_plan]"
        ))
        .is_err());
        assert!(parse_ordered_policy_input_pair_mode(
            base.as_bytes(),
            false,
            false,
            false,
            false,
            true,
            false,
            false,
            false,
            true,
            true,
            true
        )
        .is_err());
    }
}

#[cfg(test)]
mod relational_input_row_policy_tests {
    use super::*;
    #[test]
    fn relational_input_row_requires_exact_versioned_manifest() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_relational_row_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"writer\"\nca_sha256=\"{}\"\nsteps=[\"insert:add_audit\",\"lookup:obtain_invoice\",\"lookup:obtain_version\",\"update:revise_invoice\",\"lookup:obtain_invoice\"]\ninputs=[\"invoice:InvoiceId\",\"audit:AuditId\",\"amount:UInt64\",\"message:String\"]\nnative_input=\"amount:UInt64\"\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_row_mode(
                s.as_bytes(),
                false,
                false,
                true,
                true,
                true,
                false,
                false,
                false,
                true,
                true,
                false,
                true,
                true,
            )
        };
        assert!(parse(&base).is_ok());
        assert!(parse(&base.replace(
            "[database.input_relational_row_plan]",
            "[database.input_relational_plan]"
        ))
        .is_err());
        assert!(parse(&base.replace("native_input=", "native_inputs=")).is_err());
        assert!(parse_ordered_policy_input_relational_mode(
            base.as_bytes(),
            false,
            false,
            true,
            true,
            true,
            false,
            false,
            false,
            true,
            true,
            false,
            true
        )
        .is_err());
    }
}

#[cfg(test)]
mod read_input_policy_tests {
    use super::*;
    #[test]
    fn read_input_manifest_requires_read_only_kind_and_no_native_import() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_read_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"reader\"\nca_sha256=\"{}\"\nsteps=[\"read:invoice_rate\",\"read:rate_cents\"]\ninputs=[\"invoice:InvoiceId\"]\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_read_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                true,
            )
        };
        assert!(parse(&base).is_ok());
        for bad in [
            base.replace("read:rate_cents", "lookup:rate_cents"),
            base.replace("read:rate_cents", "insert:rate_cents"),
            base.replace("[database.input_read_plan]", "[database.input_plan]"),
            format!("{base}native_input=\"invoice:InvoiceId\"\n"),
        ] {
            assert!(parse(&bad).is_err());
        }
    }
}

#[cfg(test)]
mod optional_read_input_policy_tests {
    use super::*;
    #[test]
    fn optional_read_input_manifest_seals_cardinality_separately() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_optional_read_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"reader\"\nca_sha256=\"{}\"\nsteps=[\"read:invoice_rate\",\"optional:rate_cents\"]\ninputs=[\"invoice:InvoiceId\"]\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_optional_read_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                true,
                true,
            )
        };
        assert_eq!(
            parse(&base).unwrap().optional_steps,
            [1].into_iter().collect()
        );
        for bad in [
            base.replace("optional:rate_cents", "read:rate_cents"),
            base.replace("optional:rate_cents", "lookup:rate_cents"),
            base.replace(
                "[database.input_optional_read_plan]",
                "[database.input_read_plan]",
            ),
        ] {
            assert!(parse(&bad).is_err());
        }
        assert!(parse_ordered_policy_input_read_mode(
            base.as_bytes(),
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            true,
            false,
            false,
            false,
            false,
            false,
            true
        )
        .is_err());
    }
}

#[cfg(test)]
mod record_read_input_policy_tests {
    use super::*;
    #[test]
    fn record_manifest_is_not_scalar_optional_or_mixed() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_record_read_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"reader\"\nca_sha256=\"{}\"\nsteps=[\"read:invoice_rate\",\"record:rate_details\"]\ninputs=[\"invoice:InvoiceId\"]\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_record_read_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                true,
            )
        };
        assert_eq!(
            parse(&base).unwrap().record_steps,
            std::collections::BTreeSet::from([1])
        );
        for bad in [
            base.replace("record:rate_details", "read:rate_details"),
            base.replace("record:rate_details", "optional:rate_details"),
            base.replace("record:rate_details", "insert:rate_details"),
            base.replace(
                "[database.input_record_read_plan]",
                "[database.input_read_plan]",
            ),
            format!("{base}native_input=\"invoice:InvoiceId\"\n"),
        ] {
            assert!(parse(&bad).is_err());
        }
    }
}

#[cfg(test)]
mod nullable_record_read_input_policy_tests {
    use super::*;
    #[test]
    fn nullable_record_manifest_is_explicit() {
        let base=format!("[security]\ndefault=\"deny\"\n[database.input_nullable_record_read_plan]\nport=55433\ndatabase=\"fixture\"\nrole=\"reader\"\nca_sha256=\"{}\"\nsteps=[\"read:invoice_rate\",\"nullable_record:rate_details\"]\ninputs=[\"invoice:InvoiceId\"]\n","a".repeat(64));
        let parse = |s: &str| {
            parse_ordered_policy_input_nullable_record_read_mode(
                s.as_bytes(),
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                false,
                false,
                false,
                false,
                true,
                false,
                true,
                true,
            )
        };
        assert_eq!(
            parse(&base).unwrap().record_steps,
            std::collections::BTreeSet::from([1])
        );
        for bad in [
            base.replace("nullable_record:rate_details", "record:rate_details"),
            base.replace("nullable_record:rate_details", "read:rate_details"),
            base.replace("nullable_record:rate_details", "optional:rate_details"),
            base.replace(
                "[database.input_nullable_record_read_plan]",
                "[database.input_record_read_plan]",
            ),
        ] {
            assert!(parse(&bad).is_err());
        }
    }
}
