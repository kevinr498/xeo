use std::{
    env,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};
#[path = "arm64.rs"]
mod arm64;
#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeTarget {
    X86_64,
    Aarch64,
}
const HELP:&str=concat!("Xeo ",env!("CARGO_PKG_VERSION")," (experimental Linux x86_64 bootstrap)\n\nUsage:\n  xeo check [--target linux-aarch64] SOURCE.xeo\n  xeo verify [--target linux-aarch64] SOURCE.xeo\n  xeo db generate SCHEMA.xeo\n  xeo db diff OLD.xeo NEW.xeo\n  xeo db plan OLD.xeo NEW.xeo\n  xeo db verify-plan SOURCE.xeo  (offline checked calculation evidence)\n  xeo db migrate|status OLD.xeo NEW.xeo --plan-sha256 HEX --migration-config FILE --ca FILE --secret-file FILE (optional libpq)\n  xeo db run SOURCE.xeo --ca FILE --secret-file FILE [--inputs FILE for input plan]  (optional libpq feature only)\n  xeo build [--release] [--size|--speed] [--target linux-x86_64|linux-aarch64] SOURCE.xeo [-o OUTPUT]\n  xeo run [--target linux-aarch64 on native Linux AArch64] SOURCE.xeo\n  xeoc [--target linux-aarch64] SOURCE.xeo [-o OUTPUT]\n\nDefault x86 output: SOURCE_DIRECTORY/build/SOURCE_STEM.\nExplicit experimental Linux AArch64 output: SOURCE_DIRECTORY/build/linux-aarch64/SOURCE_STEM (immutable value console only; no native parity claim).\nSupports console and manifest-approved loopback TCP and restricted HTTP/1.1 static serving.\nOffline typed PostgreSQL schema and queries; experimental optional brokered integer DB assertion, checked Optional handler, exact two-INSERT transaction with optional typed rollback handler, closed serializable native lookup/computation/INSERT scope, or bounded ordered native transaction plans with optional role-bound tenant scope only. No general database app runtime, arbitrary writes, automatic migration execution, production HTTP, TLS web or general filesystem capabilities.\n");
pub fn entry(compiler: bool) -> i32 {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    match execute(args, compiler) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("{msg}");
            1
        }
    }
}
#[cfg(feature = "libpq")]
#[path = "broker.rs"]
mod broker;
#[path = "migration.rs"]
mod migration;
/// Canonical source-bound proof evidence used identically by offline review
/// and the trusted broker. Neither accepts an editable evidence file.
fn verified_plan_evidence(
    app: &xeo_compiler::db::OrderedApplication,
    source_sha: &str,
) -> Result<Vec<u8>, String> {
    if source_sha.len() != 64
        || !source_sha
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err("error[DB-017]: invalid source digest".into());
    }
    let proof = app
        .canonical_proofs()
        .ok_or("error[DB-017]: missing verified plan proof")?;
    let header = if app.input_transfer().is_some() {
        b"xeo-db-calculation-proofs-v4\n"
    } else if app.input_debit().is_some() {
        b"xeo-db-calculation-proofs-v3\n"
    } else if app.is_input_relational() {
        b"xeo-db-calculation-proofs-v2\n"
    } else {
        b"xeo-db-calculation-proofs-v1\n"
    };
    let rest = proof
        .strip_prefix(header)
        .ok_or("error[DB-017]: invalid sealed proof format")?;
    let mut evidence = header.to_vec();
    evidence.extend_from_slice(format!("source.sha256={source_sha}\n").as_bytes());
    evidence.extend_from_slice(rest);
    Ok(evidence)
}
fn digest_bytes(bytes: &[u8]) -> Result<String, String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "error[DB-017]: cannot hash evidence")?;
    child
        .stdin
        .take()
        .ok_or("error[DB-017]: missing digest pipe")?
        .write_all(bytes)
        .map_err(|_| "error[DB-017]: cannot hash evidence")?;
    let output = child
        .wait_with_output()
        .map_err(|_| "error[DB-017]: cannot hash evidence")?;
    let hash = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|s| s.split_whitespace().next())
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
        .ok_or("error[DB-017]: invalid evidence digest")?;
    if !output.status.success() {
        return Err("error[DB-017]: evidence digest failed".into());
    }
    Ok(hash.into())
}
fn verify_plan(args: &[OsString]) -> Result<i32, String> {
    if args.len() != 1 {
        return Err("usage: xeo db verify-plan SOURCE.xeo".into());
    }
    let source = crate::policy::canonical_source(Path::new(&args[0]))?;
    if source.extension().and_then(|s| s.to_str()) != Some("xeo") {
        return Err("error[DB-017]: expected Xeo source".into());
    }
    let text = crate::policy::read_source(&source)?;
    let app = if xeo_compiler::db::is_input_relational_transfer_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_input_relational_transfer_ordered_application(&text)
    } else if xeo_compiler::db::is_input_relational_row_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_input_relational_row_ordered_application(&text)
    } else if xeo_compiler::db::is_input_relational_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_input_relational_ordered_application(&text)
    } else if xeo_compiler::db::is_input_verified_pair_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_input_verified_pair_ordered_application(&text)
    } else if xeo_compiler::db::is_input_verified_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_input_verified_ordered_application(&text)
    } else if xeo_compiler::db::is_checked_conservation_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_checked_conservation_ordered_application(&text)
    } else if xeo_compiler::db::is_verified_conservation_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_verified_conservation_ordered_application(&text)
    } else if xeo_compiler::db::is_verified_row_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_verified_row_ordered_application(&text)
    } else if xeo_compiler::db::is_verified_version_ordered_application(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?
    {
        xeo_compiler::db::parse_verified_version_ordered_application(&text)
    } else {
        xeo_compiler::db::parse_verified_ordered_application(&text)
    }
    .map_err(|d| d.render(&source.to_string_lossy(), &text))?;
    let sha = digest_bytes(text.as_bytes())?;
    let evidence = verified_plan_evidence(&app, &sha)?;
    let proof_sha = digest_bytes(&evidence)?;
    print!("Verified calculation contracts over checked typed IR only; no database connection or native compiler correctness proof.\nSource SHA-256: {sha}\nProof evidence SHA-256: {proof_sha}\n{}",std::str::from_utf8(&evidence).map_err(|_|"error[DB-017]: invalid evidence text")?);
    Ok(0)
}
fn execute(args: Vec<OsString>, compiler: bool) -> Result<i32, String> {
    // No broker or schema command is enabled on the initial native ARM host
    // subset. This guard precedes any feature-specific dispatch.
    if arm64::native_host() && !compiler && args.first().is_some_and(|a| a == "db") {
        return Err("error[TARGET-002]: database commands are unsupported on the experimental Linux AArch64 host".into());
    }
    if !compiler
        && args.first().is_some_and(|a| a == "db")
        && args.get(1).is_some_and(|a| a == "verify-plan")
    {
        return verify_plan(&args[2..]);
    }
    if !compiler
        && args.first().is_some_and(|a| a == "db")
        && args.get(1).is_some_and(|a| a == "migrate" || a == "status")
    {
        #[cfg(feature = "libpq")]
        {
            return migration::apply(args[1] == "status", &args[2..]);
        }
        #[cfg(not(feature = "libpq"))]
        {
            return Err(
                "error[DB-015]: migration application requires optional libpq feature".into(),
            );
        }
    }
    if !compiler
        && args.first().is_some_and(|a| a == "db")
        && args.get(1).is_some_and(|a| a == "diff" || a == "plan")
    {
        return migration::execute(args[1] == "plan", &args[2..]);
    }
    if !compiler
        && args.first().is_some_and(|a| a == "db")
        && args.get(1).is_some_and(|a| a == "run")
    {
        #[cfg(feature = "libpq")]
        {
            return broker::run(&args[2..]);
        }
        #[cfg(not(feature = "libpq"))]
        {
            return Err("error[DB-009]: database broker requires optional libpq feature".into());
        }
    }
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print!("{HELP}");
        return Ok(0);
    }
    if args[0] == "--version" {
        if arm64::native_host() {
            println!("xeo {} (experimental linux-aarch64 console subset; explicit target required)", env!("CARGO_PKG_VERSION"));
        } else {
            println!(
                "xeo {} (experimental linux-x86_64)",
                env!("CARGO_PKG_VERSION")
            );
        }
        return Ok(0);
    }
    let (cmd, tail) = if !compiler && args[0] == "db" {
        if args.get(1).and_then(|x| x.to_str()) != Some("generate") {
            return Err("error[CLI-001]: supported database commands are generate, diff, plan (offline) and optional run".into());
        }
        ("db-generate", &args[2..])
    } else if compiler && !matches!(args[0].to_str(), Some("build" | "check" | "run" | "verify")) {
        ("build", &args[..])
    } else {
        (
            args[0].to_str().ok_or("invalid command encoding")?,
            &args[1..],
        )
    };
    if !matches!(cmd, "build" | "check" | "run" | "verify" | "db-generate")
        || (cmd == "db-generate" && args[0] != "db")
    {
        return Err(format!(
            "error[CLI-001]: unsupported command '{cmd}'\n{HELP}"
        ));
    }
    let mut source = None::<PathBuf>;
    let mut output = None::<PathBuf>;
    let mut i = 0;
    let mut release = false;
    let mut profile = None;
    let mut target = None;
    while i < tail.len() {
        match tail[i].to_str() {
            Some("-o" | "--output") => {
                if cmd != "build" || output.is_some() || i + 1 >= tail.len() {
                    return Err("error[CLI-001]: expected one -o OUTPUT on build".into());
                }
                i += 1;
                output = Some(PathBuf::from(&tail[i]));
            }
            Some("--target") => {
                if !matches!(cmd, "build" | "run" | "check" | "verify") || target.is_some() || i + 1 >= tail.len() {
                    return Err("error[CLI-001]: expected one --target linux-x86_64|linux-aarch64 on build, run, check or verify".into());
                }
                i += 1;
                target = Some(match tail[i].to_str() {
                    Some("linux-x86_64") => NativeTarget::X86_64,
                    Some("linux-aarch64") => NativeTarget::Aarch64,
                    _ => return Err("error[TARGET-001]: unsupported native target; expected linux-x86_64 or experimental linux-aarch64".into()),
                });
            }
            Some("--release") if cmd == "build" => release = true,
            Some("--size" | "--speed") if cmd == "build" => {
                let requested = tail[i].to_str().unwrap();
                if let Some(previous) = profile {
                    if previous != requested {
                        return Err(
                            "error[CLI-001]: --size and --speed are mutually exclusive".into()
                        );
                    }
                }
                profile = Some(requested)
            }
            Some(s) if s.starts_with('-') => {
                return Err(format!("error[CLI-001]: unsupported option '{s}'"))
            }
            _ => {
                if source.is_some() {
                    return Err("error[CLI-001]: exactly one source file is required".into());
                }
                source = Some(PathBuf::from(&tail[i]))
            }
        }
        i += 1;
    }
    if profile.is_some() && !release {
        return Err("error[CLI-001]: --size/--speed require --release".into());
    }
    let source = source.ok_or("error[CLI-001]: source file is required")?;
    if source.extension().and_then(|x| x.to_str()) != Some("xeo") {
        return Err("error[CLI-001]: expected a .xeo source file".into());
    }
    let target = match target {
        Some(t) => t,
        None if arm64::x86_host() => NativeTarget::X86_64,
        None => return Err("error[TARGET-001]: non-x86 hosts require explicit --target linux-aarch64 on supported little-endian Linux AArch64".into()),
    };
    match target {
        NativeTarget::X86_64 if !arm64::x86_host() =>
            return Err("error[TARGET-001]: x86_64 backend requires a little-endian Linux x86_64 host".into()),
        NativeTarget::Aarch64 if !arm64::x86_host() && !arm64::native_host() =>
            return Err("error[TARGET-001]: Linux AArch64 backend requires little-endian Linux x86_64 or AArch64 host".into()),
        NativeTarget::Aarch64 if cmd == "run" && !arm64::native_host() =>
            return Err("error[TARGET-001]: cross-built AArch64 executables cannot be run by xeo on x86_64; use an actual Linux AArch64 kernel".into()),
        _ => {}
    }
    let is_arm = target == NativeTarget::Aarch64;
    let source = crate::policy::canonical_source(&source)?;
    let source_dir = source.parent().ok_or("invalid source path")?;
    let policy_input = crate::policy::discover(source_dir)?;
    let manifest = policy_input.as_ref().map(|x| &x.manifest);
    let text = crate::policy::read_source(&source)?;
    let schema_source = xeo_compiler::db::is_schema_source(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?;
    if schema_source {
        if is_arm {
            return Err("error[TARGET-002]: database profiles are unsupported in the Linux AArch64 console subset".into());
        }
        if compiler || !matches!(cmd, "check" | "db-generate") {
            return Err("error[DB-001]: schema-only std.db source has no executable; use xeo check or xeo db generate".into());
        }
        let schema = xeo_compiler::db::parse_schema(&text)
            .map_err(|d| d.render(&source.to_string_lossy(), &text))?;
        if cmd == "check" {
            println!("Checked {} PostgreSQL model(s), {} nominal scalar type(s). Offline schema only; no database connection or execution.",schema.models().len(),schema.nominals().len());
            return Ok(0);
        }
        return generate_schema_artifacts(&source, &text, &schema, policy_input.as_ref());
    }
    if cmd == "db-generate" {
        return Err("error[DB-001]: xeo db generate requires a schema-only source beginning with import std.db".into());
    }
    if matches!(cmd, "check" | "verify") {
        let ir = if is_arm {
            xeo_compiler::check_aarch64_with_asset_loader(&text,manifest, |name| crate::policy::read_asset(source_dir,name))
        } else {
            xeo_compiler::check_with_asset_loader(&text,manifest, |name| crate::policy::read_asset(source_dir,name))
        }.map_err(|d| d.render(&source.to_string_lossy(), &text))?;
        if is_arm {
            if manifest.and_then(|m|m.gc_pages_approved())!=ir.gc_pages {
                return Err("error[TARGET-002]: approved GC pages must match active ARM graph operations; unused grant is not admitted".into());
            }
            if manifest.and_then(|m|m.heap_pages_approved())!=ir.heap_pages {
                return Err("error[TARGET-002]: approved heap pages must match actual ARM heap allocation; unused grant is not admitted".into());
            }
            if manifest.and_then(|m|m.tcp_port_approved())!=ir.listener.as_ref().map(|l|l.port) {
                return Err("error[TARGET-002]: approved inbound TCP must match the exact ARM listener".into());
            }
            xeo_compiler::aarch64::validate(&ir).map_err(|d| d.render(&source.to_string_lossy(), &text))?;
            println!("Checked {} function(s). Experimental Linux AArch64 {} target checks passed.", ir.functions.len(), if ir.listener.as_ref().is_some_and(|l|!l.site_assets.is_empty()) {"bounded static site loopback fd3/fd4, three exact routes, exact close/reset, exit"} else if ir.listener.as_ref().is_some_and(|l|l.connection_budget.is_some()) {"bounded sequential HTML loopback listener"} else if ir.listener.as_ref().is_some_and(|l|l.asset_name.is_some()) {"embedded HTML loopback listener"} else if ir.listener.as_ref().is_some_and(|l|l.http) {"literal HTTP loopback listener"} else if ir.listener.is_some() {"raw loopback listener"} else if ir.gc_layout.is_some() {"isolated typed homogeneous managed graph"} else if ir.gc_pages.is_some() {"isolated bounded managed graph"} else {"immutable-value console"});
            if cmd=="check" && ir.proofs.is_empty(){return Ok(0);}
        }
        if cmd == "verify" && ir.proofs.is_empty() {
            return Err("error[VERIFY-001]: no finite ensures obligations declared".into());
        }
        println!(
            "Checked {} function(s). {} capability checks passed.",
            ir.functions.len(),
            if ir
                .listener
                .as_ref()
                .is_some_and(|l| !l.site_assets.is_empty())
            {
                "Bounded static site HTTP"
            } else if ir
                .listener
                .as_ref()
                .is_some_and(|l| l.connection_budget.is_some())
            {
                "Bounded sequential embedded HTML HTTP"
            } else if ir.listener.as_ref().is_some_and(|l| l.asset_name.is_some()) {
                "Embedded HTML loopback HTTP"
            } else if ir.listener.as_ref().is_some_and(|l| l.http) {
                "Literal loopback HTTP"
            } else if ir.listener.is_some() {
                "Literal loopback listener"
            } else {
                "Types and console"
            }
        );
        if ir.proofs.is_empty() {
            println!("No finite postconditions declared; general formal verification unsupported.");
        } else {
            for proof in &ir.proofs {
                if let Some(a) = &proof.affine {
                    let intervals = proof
                        .parameters
                        .iter()
                        .zip(&a.intervals)
                        .map(|((name, _), (lo, hi))| format!("{name}=[{lo},{hi}]"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    if let Some(r) = &a.sum_relation {
                        println!("  {}: VERIFIED sum relational affine typed IR postcondition (box bounds {intervals}; parameter sum <= {}; {} feasible vertices; return range [{},{}]; symbolic, not enumerated)",proof.function,r.maximum_sum,r.vertices.len(),a.result_range.0,a.result_range.1);
                    } else if let Some(r) = &a.relation {
                        println!("  {}: VERIFIED relational affine typed IR postcondition (box bounds {intervals}; parameter {} - parameter {} >= {}; {} feasible vertices; return range [{},{}]; symbolic, not enumerated)",proof.function,r.greater_parameter,r.lesser_parameter,r.minimum_difference,r.vertices.len(),a.result_range.0,a.result_range.1);
                    } else {
                        println!("  {}: VERIFIED affine typed IR postcondition (exact admitted box {intervals}; return range [{},{}]; symbolic, not enumerated)",proof.function,a.result_range.0,a.result_range.1);
                    }
                    continue;
                }
                if proof.has_requires {
                    println!("  {}: VERIFIED finite typed IR conditional postcondition ({} valuations: {} admitted, {} excluded; {} evaluated nodes; mandatory native precondition gate)",proof.function,proof.valuations,proof.admitted,proof.excluded,proof.evaluated_nodes);
                    continue;
                }
                println!("  {}: VERIFIED finite typed IR postcondition ({} valuations, {} evaluated nodes)",proof.function,proof.valuations,proof.evaluated_nodes);
            }
            if ir.proofs.iter().any(|p| p.affine.is_some()) {
                println!("{} checked contract(s) verified over typed IR; no native compiler correctness proof.",ir.proofs.len());
            } else {
                println!(
                    "{} finite postcondition(s) verified; no native compiler correctness proof.",
                    ir.proofs.len()
                );
            }
        }
        return Ok(0);
    }
    if release || profile.is_some() {
        eprintln!("note: all bootstrap builds use the same stripped native backend; optimization profiles are not yet differentiated")
    }
    let (ir, mut asm) = if is_arm {
        let ir = xeo_compiler::check_aarch64_with_asset_loader(&text, manifest, |name| {
            crate::policy::read_asset(source_dir,name)
        }).map_err(|d| d.render(&source.to_string_lossy(), &text))?;
        if manifest.and_then(|m|m.gc_pages_approved())!=ir.gc_pages {
                return Err("error[TARGET-002]: approved GC pages must match active ARM graph operations; unused grant is not admitted".into());
            }
            if manifest.and_then(|m|m.heap_pages_approved())!=ir.heap_pages {
            return Err("error[TARGET-002]: approved heap pages must match actual ARM heap allocation; unused grant is not admitted".into());
        }
        if manifest.and_then(|m|m.tcp_port_approved())!=ir.listener.as_ref().map(|l|l.port) {
            return Err("error[TARGET-002]: approved inbound TCP must match the exact ARM listener".into());
        }
        let asm = xeo_compiler::aarch64::generate(&ir).map_err(|d| d.render(&source.to_string_lossy(), &text))?;
        (ir, asm)
    } else {
        xeo_compiler::assembly_with_asset_loader(&text, manifest, |name| {
            crate::policy::read_asset(source_dir, name)
        }).map_err(|d| d.render(&source.to_string_lossy(), &text))?
    };
    let arm_arena = is_arm && xeo_compiler::aarch64::uses_arena(&ir);
    let arm_exceptions = is_arm && xeo_compiler::aarch64::uses_exceptions(&ir);
    let arm_finally = is_arm && xeo_compiler::aarch64::uses_finally(&ir);
    let arm_loans = is_arm && xeo_compiler::aarch64::uses_local_loans(&ir);
    let stem = source.file_stem().ok_or("invalid source file stem")?;
    let output = output.unwrap_or_else(|| {
        let base = source_dir.join("build");
        if is_arm { base.join("linux-aarch64").join(stem) } else { base.join(stem) }
    });
    let output = if output.is_absolute() {
        output
    } else {
        env::current_dir().map_err(|e| e.to_string())?.join(output)
    };
    let output_dir = output.parent().ok_or("invalid output path")?;
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("error[BUILD-001]: cannot create output directory: {e}"))?;
    let output_dir = fs::canonicalize(output_dir).map_err(|e| e.to_string())?;
    let output = output_dir.join(output.file_name().ok_or("invalid output filename")?);
    let asset_name = ir.listener.as_ref().and_then(|l| l.asset_name.as_deref());
    let connection_budget = ir.listener.as_ref().and_then(|l| l.connection_budget);
    let site_assets = ir
        .listener
        .as_ref()
        .map(|l| l.site_assets.as_slice())
        .unwrap_or(&[]);
    let site = !site_assets.is_empty();
    let mut asset_paths = asset_name
        .map(|name| source_dir.join(name))
        .into_iter()
        .collect::<Vec<_>>();
    asset_paths.extend(site_assets.iter().map(|a| source_dir.join(&a.name)));
    // Avoid clobbering source or existing non-regular files with a user-chosen
    // output path. Existing binaries may be atomically replaced on success.
    for candidate in std::iter::once(output.clone())
        .chain(
            [
                ".security.json",
                ".verification.json",
                ".sbom.json",
                ".provenance.json",
            ]
            .iter()
            .map(|s| append_suffix(&output, s)),
        )
        .chain(site.then(|| append_suffix(&output, ".assets.json")))
    {
        if asset_paths.contains(&candidate) {
            return Err("error[BUILD-001]: output must not overwrite embedded static asset".into());
        }
        if candidate == source
            || policy_input.as_ref().is_some_and(|p| candidate == p.path)
            || candidate.file_name().is_some_and(|name| name == "xeo.toml")
        {
            return Err(
                "error[BUILD-001]: output must not overwrite source or capability manifest".into(),
            );
        }
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if !meta.file_type().is_file() {
                return Err(format!(
                    "error[BUILD-001]: unsafe existing output path {}",
                    candidate.display()
                ));
            }
            if fs::canonicalize(&candidate).ok().as_ref() == Some(&source) {
                return Err(
                    "error[BUILD-001]: output must not overwrite source or capability manifest"
                        .into(),
                );
            }
        }
    }
    let stage = Stage::new(&output_dir).map_err(|e| format!("error[BUILD-001]: {e}"))?;
    let a = stage.0.join("module.s");
    let o = stage.0.join("module.o");
    let exe = stage.0.join("application");
    let (mode, approved_json, raw_hash_json, canonical_hash_json, embedded, evidence) =
        if let Some(input) = &policy_input {
            let raw_path = stage.0.join("manifest.input");
            fs::write(&raw_path, &input.raw).map_err(|e| e.to_string())?;
            let raw_hash = digest(&raw_path)?;
            let mut canonical = match &ir.listener {
                None if input.manifest.gc_pages_approved().is_some() => input.manifest.canonical_policy_with_gc(ir.stdout, ir.gc_pages),
                None if input.manifest.heap_pages_approved().is_some() => input
                    .manifest
                    .canonical_policy_with_heap(ir.stdout, ir.heap_pages),
                Some(l) if !l.site_assets.is_empty() => input
                    .manifest
                    .canonical_policy_with_site(l.port, l.connection_budget.unwrap()),
                Some(l) if l.connection_budget.is_some() => input
                    .manifest
                    .canonical_policy_with_html_asset_many(l.port, l.connection_budget.unwrap()),
                Some(l) if l.asset_name.is_some() => {
                    input.manifest.canonical_policy_with_html_asset(l.port)
                }
                Some(l) if l.http => input.manifest.canonical_policy_with_http(l.port),
                _ => input.manifest.canonical_policy_with_listener(
                    ir.stdout,
                    ir.listener.as_ref().map(|l| l.port),
                ),
            };
            if ir.heap_vec {canonical.push_str("memory.heap.vector=bounded-scalar-v1\n");}
            if ir.heap_access {canonical.push_str("memory.heap.access=copy-peek-whole-replace-v1\n");}
            if ir.heap_transfer {canonical.push_str("memory.heap.ownership=affine-by-value-functions-v1\n");}
            if let Some(layout)=&ir.gc_layout{canonical.push_str(&layout.canonical_policy());}
            let canonical_path = stage.0.join("manifest.effective");
            fs::write(&canonical_path, canonical.as_bytes()).map_err(|e| e.to_string())?;
            let canonical_hash = digest(&canonical_path)?;
            let evidence = crate::policy::embed(&mut asm, canonical.as_bytes(), &canonical_hash)?;
            (
                "manifest",
                input.manifest.stdout_approved().to_string(),
                format!(r#""{raw_hash}""#),
                format!(r#""{canonical_hash}""#),
                true,
                Some(evidence),
            )
        } else {
            (
                "legacy_bootstrap",
                "null".into(),
                "null".into(),
                "null".into(),
                false,
                None,
            )
        };
    let (asset_digest, asset_size, asset_evidence) = if let Some(name) = asset_name {
        let payload = &ir.listener.as_ref().unwrap().payload;
        let snapshot = stage.0.join("asset.input");
        fs::write(&snapshot, payload.as_bytes()).map_err(|e| e.to_string())?;
        let sha = digest(&snapshot)?;
        let evidence = crate::policy::embed_asset(&mut asm, name, payload.len(), &sha)?;
        (Some(sha), Some(payload.len()), Some(evidence))
    } else {
        (None, None, None)
    };
    let mut site_evidence = Vec::new();
    let mut site_rows = Vec::new();
    let mut site_manifest_sha = None;
    if site {
        let mut canonical = String::from("xeo-site-assets-v1\n");
        for (i, asset) in site_assets.iter().enumerate() {
            let snapshot = stage.0.join(format!("site-asset-{i}.input"));
            fs::write(&snapshot, asset.payload.as_bytes()).map_err(|e| e.to_string())?;
            let sha = digest(&snapshot)?;
            site_evidence.push(crate::policy::embed_asset(
                &mut asm,
                &asset.name,
                asset.payload.len(),
                &sha,
            )?);
            // Fixed order and delimiter-safe grammar; canonical content binds
            // each exact route/name/MIME/length/digest, independent of location.
            canonical.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                asset.route,
                asset.name,
                asset.payload.len(),
                asset.mime,
                sha
            ));
            site_rows.push(format!("{{\"route\": \"{}\", \"name\": \"{}\", \"bytes\": {}, \"mime\": \"{}\", \"sha256\": \"{}\"}}",asset.route,asset.name,asset.payload.len(),asset.mime,sha));
        }
        let snapshot = stage.0.join("site-manifest.input");
        fs::write(&snapshot, canonical.as_bytes()).map_err(|e| e.to_string())?;
        let sha = digest(&snapshot)?;
        site_evidence.push(crate::policy::embed_site_manifest(
            &mut asm,
            canonical.as_bytes(),
            &sha,
        )?);
        site_manifest_sha = Some(sha);
    }
    // Hash exact source bytes consumed, and bind finite-model evidence to them.
    let input = stage.0.join("input.xeo");
    fs::write(&input, text.as_bytes()).map_err(|e| e.to_string())?;
    let source_hash = digest(&input)?;
    let mut proof_rows = Vec::new();
    let mut proof_sha = None;
    let mut proof_evidence = None;
    let conditional_proofs = ir.proofs.iter().any(|p| p.has_requires);
    let affine_proofs = ir.proofs.iter().any(|p| p.affine.is_some());
    let relational_proofs = ir
        .proofs
        .iter()
        .any(|p| p.affine.as_ref().is_some_and(|a| a.relation.is_some()));
    let sum_proofs = ir
        .proofs
        .iter()
        .any(|p| p.affine.as_ref().is_some_and(|a| a.sum_relation.is_some()));
    if !ir.proofs.is_empty() {
        let version = if conditional_proofs { 2 } else { 1 };
        let mut canonical = if sum_proofs {
            format!(
                "xeo-checked-contracts-v5\nsource.sha256={source_hash}\nmodel=checked-typed-ir\n"
            )
        } else if relational_proofs {
            format!(
                "xeo-checked-contracts-v4\nsource.sha256={source_hash}\nmodel=checked-typed-ir\n"
            )
        } else if affine_proofs {
            format!(
                "xeo-checked-contracts-v3\nsource.sha256={source_hash}\nmodel=checked-typed-ir\n"
            )
        } else {
            format!("xeo-finite-model-v{version}\nsource.sha256={source_hash}\nmodel=checked-typed-ir\n")
        };
        for proof in &ir.proofs {
            let param_text = proof
                .parameters
                .iter()
                .map(|(n, t)| format!("{n}:{t}"))
                .collect::<Vec<_>>()
                .join(",");
            if let Some(a) = &proof.affine {
                if let Some(r) = &a.sum_relation {
                    let bounds = a
                        .intervals
                        .iter()
                        .map(|(lo, hi)| format!("{lo}:{hi}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let points = r
                        .vertices
                        .iter()
                        .map(|p| format!("{}:{}", p[0], p[1]))
                        .collect::<Vec<_>>()
                        .join(",");
                    canonical.push_str(&format!(
                        "sum-relational-affine\t{}\t{}\t{}\t{}\t{}\t1:1:{}\t{}\t{}:{}\t{}\n",
                        proof.function,
                        param_text,
                        proof.return_type,
                        proof.has_requires,
                        bounds,
                        r.maximum_sum,
                        points,
                        a.result_range.0,
                        a.result_range.1,
                        proof.expression_nodes
                    ));
                    let params = proof
                        .parameters
                        .iter()
                        .zip(&a.intervals)
                        .map(|((n, t), (lo, hi))| {
                            format!(
                                r#"{{"name":"{n}","type":"{t}","box_min":"{lo}","box_max":"{hi}"}}"#
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    let vertices = r
                        .vertices
                        .iter()
                        .map(|p| format!(r#"["{}","{}"]"#, p[0], p[1]))
                        .collect::<Vec<_>>()
                        .join(",");
                    proof_rows.push(format!(r#"{{"function":"{}","algorithm":"checked_affine_integer_sum_polytope_v1","parameters":[{params}],"return_type":"{}","has_requires":{},"sum_relation":{{"coefficient_x":"1","coefficient_y":"1","maximum_sum":"{}"}},"vertices":[{vertices}],"result_min":"{}","result_max":"{}","expression_nodes":{},"enumerated":false,"property":"all admitted integer inputs return normally and satisfy checked affine comparisons"}}"#,proof.function,proof.return_type,proof.has_requires,r.maximum_sum,a.result_range.0,a.result_range.1,proof.expression_nodes));
                    continue;
                }
                if let Some(r) = &a.relation {
                    let bounds = a
                        .intervals
                        .iter()
                        .map(|(lo, hi)| format!("{lo}:{hi}"))
                        .collect::<Vec<_>>()
                        .join(",");
                    let points = r
                        .vertices
                        .iter()
                        .map(|p| format!("{}:{}", p[0], p[1]))
                        .collect::<Vec<_>>()
                        .join(",");
                    canonical.push_str(&format!(
                        "relational-affine\t{}\t{}\t{}\t{}\t{}\t{}:{}:{}\t{}\t{}:{}\t{}\n",
                        proof.function,
                        param_text,
                        proof.return_type,
                        proof.has_requires,
                        bounds,
                        r.greater_parameter,
                        r.lesser_parameter,
                        r.minimum_difference,
                        points,
                        a.result_range.0,
                        a.result_range.1,
                        proof.expression_nodes
                    ));
                    let params = proof
                        .parameters
                        .iter()
                        .zip(&a.intervals)
                        .map(|((n, t), (lo, hi))| {
                            format!(
                                r#"{{"name":"{n}","type":"{t}","box_min":"{lo}","box_max":"{hi}"}}"#
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    let vertices = r
                        .vertices
                        .iter()
                        .map(|p| format!(r#"["{}","{}"]"#, p[0], p[1]))
                        .collect::<Vec<_>>()
                        .join(",");
                    proof_rows.push(format!(r#"{{"function":"{}","algorithm":"checked_affine_integer_order_polytope_v1","parameters":[{params}],"return_type":"{}","has_requires":{},"relation":{{"greater_parameter":{},"lesser_parameter":{},"minimum_difference":"{}"}},"vertices":[{vertices}],"result_min":"{}","result_max":"{}","expression_nodes":{},"enumerated":false,"property":"all admitted integer inputs return normally and satisfy checked affine comparisons"}}"#,proof.function,proof.return_type,proof.has_requires,r.greater_parameter,r.lesser_parameter,r.minimum_difference,a.result_range.0,a.result_range.1,proof.expression_nodes));
                    continue;
                }
                let intervals = a
                    .intervals
                    .iter()
                    .map(|(lo, hi)| format!("{lo}:{hi}:{}", hi - lo + 1))
                    .collect::<Vec<_>>()
                    .join(",");
                canonical.push_str(&format!(
                    "affine\t{}\t{}\t{}\t{}\t{}\t{}:{}\t{}\n",
                    proof.function,
                    param_text,
                    proof.return_type,
                    proof.has_requires,
                    intervals,
                    a.result_range.0,
                    a.result_range.1,
                    proof.expression_nodes
                ));
                let params=proof.parameters.iter().zip(&a.intervals).map(|((n,t),(lo,hi))|format!(r#"{{"name":"{n}","type":"{t}","min":"{lo}","max":"{hi}","cardinality":"{}"}}"#,hi-lo+1)).collect::<Vec<_>>().join(",");
                proof_rows.push(format!(r#"{{"function":"{}","algorithm":"checked_affine_integer_box_v1","parameters":[{params}],"return_type":"{}","has_requires":{},"result_min":"{}","result_max":"{}","expression_nodes":{},"enumerated":false,"property":"all admitted integer inputs return normally and satisfy checked affine comparisons"}}"#,proof.function,proof.return_type,proof.has_requires,a.result_range.0,a.result_range.1,proof.expression_nodes));
                continue;
            }
            if affine_proofs {
                canonical.push_str(&format!(
                    "finite\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    proof.function,
                    param_text,
                    proof.return_type,
                    proof.has_requires,
                    proof.valuations,
                    proof.admitted,
                    proof.excluded,
                    proof.requires_evaluated_nodes,
                    proof.expression_nodes,
                    proof.evaluated_nodes
                ));
            } else if conditional_proofs {
                canonical.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                    proof.function,
                    param_text,
                    proof.return_type,
                    proof.has_requires,
                    proof.valuations,
                    proof.admitted,
                    proof.excluded,
                    proof.requires_evaluated_nodes,
                    proof.expression_nodes,
                    proof.evaluated_nodes
                ));
            } else {
                canonical.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\n",
                    proof.function,
                    param_text,
                    proof.return_type,
                    proof.valuations,
                    proof.expression_nodes,
                    proof.evaluated_nodes
                ));
            }
            let params = proof
                .parameters
                .iter()
                .map(|(n, t)| format!("{{\"name\": \"{n}\", \"type\": \"{t}\"}}"))
                .collect::<Vec<_>>()
                .join(", ");
            if affine_proofs {
                proof_rows.push(format!(r#"{{"function":"{}","algorithm":"finite_exhaustive_typed_ir","parameters":[{params}],"return_type":"{}","has_requires":{},"valuations":{},"admitted":{},"excluded":{},"requires_evaluated_nodes":{},"expression_nodes":{},"evaluated_nodes":{},"enumerated":true}}"#,proof.function,proof.return_type,proof.has_requires,proof.valuations,proof.admitted,proof.excluded,proof.requires_evaluated_nodes,proof.expression_nodes,proof.evaluated_nodes));
            } else if conditional_proofs {
                let property = if proof.has_requires {
                    "precondition total over full finite domain; admitted inputs return normally and satisfy ensures; excluded inputs outside body/postcondition proof domain"
                } else {
                    "total normal return and declared Boolean ensures for every modeled input"
                };
                proof_rows.push(format!("{{\"function\": \"{}\", \"parameters\": [{}], \"return_type\": \"{}\", \"has_requires\": {}, \"valuations\": {}, \"admitted\": {}, \"excluded\": {}, \"requires_evaluated_nodes\": {}, \"expression_nodes\": {}, \"evaluated_nodes\": {}, \"property\": \"{property}\"}}",proof.function,params,proof.return_type,proof.has_requires,proof.valuations,proof.admitted,proof.excluded,proof.requires_evaluated_nodes,proof.expression_nodes,proof.evaluated_nodes));
            } else {
                proof_rows.push(format!("{{\"function\": \"{}\", \"parameters\": [{}], \"return_type\": \"{}\", \"valuations\": {}, \"expression_nodes\": {}, \"evaluated_nodes\": {}, \"property\": \"total normal return and declared Boolean ensures for every modeled input\"}}",proof.function,params,proof.return_type,proof.valuations,proof.expression_nodes,proof.evaluated_nodes));
            }
        }
        let proof_path = stage.0.join("proof.effective");
        fs::write(&proof_path, canonical.as_bytes()).map_err(|e| e.to_string())?;
        let sha = digest(&proof_path)?;
        proof_evidence = Some(crate::policy::embed_finite_proof(
            &mut asm,
            canonical.as_bytes(),
            &sha,
        )?);
        proof_sha = Some(sha);
    }
    fs::write(&a, asm).map_err(|e| e.to_string())?;
    if is_arm {
        arm64::link(&a, &o, &exe, ir.stdout, arm_arena, ir.heap_pages, ir.gc_pages, ir.gc_layout.as_ref(), ir.listener.as_ref(), evidence.as_deref(),asset_evidence.as_deref(),&site_evidence,proof_evidence.as_deref())?;
    } else {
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
    }
    if let Some(evidence) = evidence {
        let binary = fs::read(&exe).map_err(|e| e.to_string())?;
        if !binary.windows(evidence.len()).any(|w| w == evidence) {
            return Err(
                "error[BUILD-004]: canonical capability evidence missing from executable".into(),
            );
        }
    }
    if let Some(evidence) = asset_evidence {
        let binary = fs::read(&exe).map_err(|e| e.to_string())?;
        let payload = ir.listener.as_ref().unwrap().payload.as_bytes();
        if !binary.windows(evidence.len()).any(|w| w == evidence)
            || !binary.windows(payload.len()).any(|w| w == payload)
        {
            return Err(
                "error[BUILD-004]: embedded HTML payload or evidence missing from executable"
                    .into(),
            );
        }
    }
    if site {
        let binary = fs::read(&exe).map_err(|e| e.to_string())?;
        if site_evidence
            .iter()
            .any(|e| !binary.windows(e.len()).any(|w| w == e))
            || site_assets.iter().any(|a| {
                !binary
                    .windows(a.payload.len())
                    .any(|w| w == a.payload.as_bytes())
            })
        {
            return Err("error[BUILD-004]: embedded site payload or manifest evidence missing from executable".into());
        }
    }
    if let Some(evidence) = proof_evidence {
        let binary = fs::read(&exe).map_err(|e| e.to_string())?;
        if !binary.windows(evidence.len()).any(|w| w == evidence) {
            return Err("error[BUILD-004]: finite proof evidence missing from executable".into());
        }
    }
    let sha = digest(&exe)?;
    let auth = ir.stdout;
    let listener_port = ir.listener.as_ref().map(|l| l.port);
    let approved_tcp_json = manifest
        .and_then(|m| m.tcp_port_approved())
        .map(|p| p.to_string())
        .unwrap_or("null".into());
    let inbound_ports = listener_port
        .map(|p| format!("[{p}]"))
        .unwrap_or("[]".into());
    let bind_address = if listener_port.is_some() {
        r#""127.0.0.1""#
    } else {
        "null"
    };
    let http = ir.listener.as_ref().is_some_and(|l| l.http);
    let profile = if site {
        "loopback-http-site-sequential"
    } else if connection_budget.is_some() {
        "loopback-http-asset-sequential"
    } else if asset_name.is_some() {
        "loopback-http-asset-one-shot"
    } else if http {
        "loopback-http-one-shot"
    } else if listener_port.is_some() {
        "loopback-one-shot"
    } else if ir.gc_layout.is_some() {
        "console-typed-managed-graph-v1"
    } else if ir.gc_pages.is_some() {
        "console-managed-graph-v1"
    } else if ir.heap_vec {
        "console-owned-heap-vector-v1"
    } else if ir.heap_access {
        "console-owned-heap-access-v1"
    } else if ir.heap_transfer {
        "console-owned-heap-transfer-v1"
    } else if ir.heap_pages.is_some() {
        "console-owned-heap-v1"
    } else {
        "console-bootstrap"
    };
    let syscall_names = if connection_budget.is_some() {
        r#"["poll(fixed record, count=1, timeout=500 or 5000ms)", "accept4(fd=3, NULL addresses, NONBLOCK|CLOEXEC)", "recvfrom(fd=4, fixed 512-byte buffer, flags=0, NULL addresses)", "sendto(fd=4, fixed 2048-byte buffer, length=1..2048, MSG_NOSIGNAL, NULL destination)", "close(fd=4)", "exit"]"#
    } else if http {
        r#"["poll(fixed record, count=1, timeout=500 or 5000ms)", "accept4(fd=3, NULL addresses, NONBLOCK|CLOEXEC)", "recvfrom(fd=4, fixed 512-byte buffer, flags=0, NULL addresses)", "sendto(fd=4, fixed 2048-byte buffer, length=1..2048, MSG_NOSIGNAL, NULL destination)", "exit"]"#
    } else if listener_port.is_some() {
        r#"["poll(fixed fd3 record, count=1, timeout=5000ms)", "accept4(fd=3, NULL addresses, NONBLOCK|CLOEXEC)", "sendto(fd=4, exact literal pointer/length, MSG_NOSIGNAL, NULL destination)", "exit"]"#
    } else if auth {
        r#"["write(fd=1)", "exit"]"#
    } else {
        r#"["exit"]"#
    };
    let budget_field = connection_budget
        .map(|n| format!("  \"connection_budget\": {n},\n"))
        .unwrap_or_default();
    let heap_field=manifest.and_then(|m|m.heap_pages_approved()).map(|approved|{let effective=ir.heap_pages.map(|p|p.to_string()).unwrap_or("null".into());let bytes=ir.heap_pages.map(|p|usize::from(p)*4096).unwrap_or(0);let blocks=ir.heap_pages.map(|p|usize::from(p)*4).unwrap_or(0);format!("  \"manifest_heap_pages_approved\": {approved},\n  \"heap_pages_effective\": {effective},\n  \"heap_mapping_bytes\": {bytes},\n  \"heap_live_block_capacity\": {blocks},\n  \"heap_block_bytes\": 1024,\n  \"heap_payload_max_qwords\": 64,\n  \"heap_mapping_executable\": false,\n  \"heap_invalid_handle_exit\": 97,\n  \"heap_exhausted_exit\": 98,\n")}).unwrap_or_default();
    let heap_transfer_field=if ir.heap_transfer { "  \"heap_affine_function_transfer\": true,\n" } else { "" };
    let heap_access_field=if ir.heap_access { "  \"heap_copy_peek_whole_replace\": true,\n" } else { "" };
    let heap_vec_field=if ir.heap_vec { "  \"heap_vector_max_capacity\": 61,\n  \"heap_vector_bounds_exit\": 101,\n  \"heap_vector_reallocates\": false,\n" } else { "" };
    let gc_field=manifest.and_then(|m|m.gc_pages_approved()).map(|approved|{let effective=ir.gc_pages.map(|p|p.to_string()).unwrap_or("null".into());let bytes=ir.gc_pages.map(|p|usize::from(p)*4096).unwrap_or(0);let blocks=ir.gc_pages.map(|p|usize::from(p)*64).unwrap_or(0);format!("  \"manifest_gc_pages_approved\": {approved},\n  \"gc_pages_effective\": {effective},\n  \"gc_mapping_bytes\": {bytes},\n  \"gc_node_capacity\": {blocks},\n  \"gc_block_bytes\": 64,\n  \"gc_root_slots\": 64,\n  \"gc_mapping_executable\": false,\n  \"gc_invalid_handle_exit\": 99,\n  \"gc_exhausted_exit\": 100,\n")}).unwrap_or_default();
    let gc_typed_field = ir
        .gc_layout
        .as_ref()
        .map(|l| {
            let types = l
                .types
                .iter()
                .map(|(name, repr)| {
                    format!("{{\"name\":\"{name}\",\"representation\":\"{repr}\"}}")
                })
                .collect::<Vec<_>>()
                .join(",");
            let roots = l
                .roots
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(",");
            format!("  \"gc_type_table\": [{types}],\n  \"gc_root_type_ids\": [{roots}],\n")
        })
        .unwrap_or_default();
    let network_limit = if ir.gc_layout.is_some() {
        "Single fixed RW non-executable managed graph mapping, exact typed lexical roots and homogeneous edges, canonical scalar payload checks, synchronous tracing, no general heap or total memory/time bound"
    } else if ir.gc_pages.is_some() {
        "Single fixed anonymous-private read-write non-executable managed graph mapping before seccomp; exact lexical roots, synchronous tracing, no post-startup mapping calls, no general heap or total memory/time bound"
    } else if ir.heap_pages.is_some() {
        "One fixed anonymous-private read-write non-executable heap mapping before seccomp; no post-startup mapping calls, no general network/filesystem capabilities, no GC, no total process memory or wall-clock bound"
    } else if connection_budget.is_some() {
        "Fixed loopback port, bounded sequential connections, no concurrency or keepalive; no general network/filesystem capabilities or wall-clock scheduling guarantee"
    } else {
        "No general network/filesystem capabilities or resource limits; one-shot listener uses only fixed loopback port, one accepted connection and bounded literal payload"
    };
    let security = if is_arm && site {arm64::site_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,listener_port.unwrap(),&site_rows,site_manifest_sha.as_deref().unwrap(),connection_budget.unwrap())} else if is_arm && connection_budget.is_some() {let l=ir.listener.as_ref().unwrap();arm64::many_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,l.port,asset_name.unwrap(),asset_digest.as_deref().unwrap(),l.payload.len(),xeo_compiler::aarch64_http::response(l).len(),connection_budget.unwrap())} else if is_arm && asset_name.is_some() {let l=ir.listener.as_ref().unwrap();arm64::asset_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,l.port,asset_name.unwrap(),asset_digest.as_deref().unwrap(),l.payload.len(),xeo_compiler::aarch64_http::response(l).len())} else if is_arm && ir.listener.as_ref().is_some_and(|l|l.http) {let l=ir.listener.as_ref().unwrap(); arm64::http_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,l.port,l.payload.len(),xeo_compiler::aarch64_http::response(l).len())} else if is_arm && ir.listener.is_some() { let l=ir.listener.as_ref().unwrap(); arm64::listener_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,l.port,l.payload.len()) } else if is_arm && ir.gc_pages.is_some(){{let report=arm64::gc_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,auth,ir.gc_pages.unwrap());if let Some(layout)=&ir.gc_layout{arm64::typed_gc_security(report,layout)}else{report}}} else if is_arm && ir.heap_pages.is_some(){{let report=arm64::heap_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,auth,ir.heap_pages.unwrap());if arm_exceptions {arm64::exceptional_heap_security(report,arm_finally)}else if ir.heap_vec{let report=if ir.heap_transfer{arm64::heap_transfer_security(report)}else{report};let report=if ir.heap_access{arm64::heap_access_security(report)}else{report};arm64::heap_vector_security(report)}else if ir.heap_access{arm64::heap_access_security(if ir.heap_transfer{arm64::heap_transfer_security(report)}else{report})}else if ir.heap_transfer{arm64::heap_transfer_security(report)}else{report}}} else if is_arm && proof_sha.is_some() {arm64::finite_security(&sha,mode,&approved_json,&raw_hash_json,&canonical_hash_json,embedded,auth,proof_sha.as_deref().unwrap())} else if is_arm { {let report=arm64::security_report(&sha, mode, &approved_json, &raw_hash_json, &canonical_hash_json, embedded, auth, arm_arena, arm_exceptions, arm_finally);if arm_loans{arm64::local_loan_security(report,arm_exceptions,arm_finally)}else{report}} } else { format!("{{\n  \"profile\": \"{profile}\",\n  \"target\": \"linux-x86_64\",\n  \"executable_sha256\": \"{sha}\",\n  \"manifest_mode\": \"{mode}\",\n  \"manifest_stdout_approved\": {approved_json},\n  \"manifest_source_sha256\": {raw_hash_json},\n  \"effective_manifest_sha256\": {canonical_hash_json},\n  \"manifest_fingerprint_embedded\": {embedded},\n  \"stdout_authorized\": {auth},\n  \"policy\": \"deny_by_default\",\n  \"manifest_inbound_tcp_approved\": {approved_tcp_json},\n  \"inbound_tcp_ports\": {inbound_ports},\n  \"inbound_bind_address\": {bind_address},\n{budget_field}{heap_field}{heap_transfer_field}{heap_access_field}{heap_vec_field}{gc_field}{gc_typed_field}  \"outbound\": [],\n  \"filesystem_read\": [],\n  \"filesystem_write\": [],\n  \"environment_access\": [],\n  \"subprocesses\": false,\n  \"post_startup_syscalls\": {syscall_names},\n  \"enforcement\": \"Linux no_new_privs and seccomp-BPF, architecture check, exact syscall allowlist\",\n  \"startup_failure_exit\": 125,\n  \"policy_embedded_in_executable\": true,\n  \"limitations\": [\"Console stdout may be any inherited fd 1 authorized by the launcher\", \"{network_limit}\", \"No separate runtime self-verification of sidecar integrity\", \"Linux-x86_64 only\"]\n}}\n") };
    let verification = if is_arm && site {arm64::site_verification(&sha,connection_budget.unwrap())} else if is_arm && connection_budget.is_some() {arm64::many_verification(&sha,connection_budget.unwrap())} else if is_arm && asset_name.is_some() {arm64::asset_verification(&sha)} else if is_arm && ir.listener.as_ref().is_some_and(|l|l.http) {arm64::http_verification(&sha)} else if is_arm && ir.listener.is_some() { arm64::listener_verification(&sha) } else if is_arm && ir.gc_pages.is_some(){{let report=arm64::gc_verification(&sha);if ir.gc_layout.is_some(){arm64::typed_gc_verification(report)}else{report}}} else if is_arm && ir.heap_pages.is_some(){{let report=arm64::heap_verification(&sha);if arm_exceptions {arm64::exceptional_heap_verification(report,arm_finally)}else if ir.heap_vec{let report=if ir.heap_transfer{arm64::heap_transfer_verification(report)}else{report};let report=if ir.heap_access{arm64::heap_access_verification(report)}else{report};arm64::heap_vector_verification(report)}else if ir.heap_access{arm64::heap_access_verification(if ir.heap_transfer{arm64::heap_transfer_verification(report)}else{report})}else if ir.heap_transfer{arm64::heap_transfer_verification(report)}else{report}}} else if is_arm && proof_sha.is_none() { {let report=arm64::verification_report(&sha, arm_arena, arm_exceptions, arm_finally);if arm_loans{arm64::local_loan_verification(report)}else{report}} } else if let Some(proof_sha) = proof_sha.as_ref() {
        let valuations = ir.proofs.iter().map(|p| p.valuations).sum::<usize>();
        let visits = ir.proofs.iter().map(|p| p.evaluated_nodes).sum::<usize>();
        if sum_proofs {
            let model = if ir
                .proofs
                .iter()
                .all(|p| p.affine.as_ref().is_some_and(|a| a.sum_relation.is_some()))
            {
                "sum_relational_affine_typed_ir"
            } else {
                "mixed_sum_relational_affine_typed_ir"
            };
            format!(
                r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","proof_evidence_sha256":"{proof_sha}","formal_verification":"{model}","obligation_count":{},"precondition_failure_exit":78,"proven_properties":[{}],"static_checks_performed":["typed IR structure","total unsigned maximum-minus-parameter guard and direct parameter/literal bounds","nonempty admitted domain","exact integral clipped-box vertices","checked i128 affine coefficient and endpoint operations","every intermediate integer width","affine comparison extrema"],"assumptions":["closed checked typed IR; exact affine extrema over integral vertices, not sampling or enumeration for sum relational obligations","precondition gate at native callee entry rejects excluded inputs","compiler lowering and native backend trusted, not independently proven"],"unsupported":["multiple or arbitrary relational constraints, nonlinear variable products, division/remainder, calls, branches or arbitrary preconditions in affine proofs","SMT, proof of generated machine code or compiler correctness","live database, concurrency or external effects"]}}
"#,
                ir.proofs.len(),
                proof_rows.join(",")
            )
        } else if relational_proofs {
            let model = if ir
                .proofs
                .iter()
                .all(|p| p.affine.as_ref().is_some_and(|a| a.relation.is_some()))
            {
                "relational_affine_typed_ir"
            } else {
                "mixed_relational_affine_typed_ir"
            };
            format!(
                r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","proof_evidence_sha256":"{proof_sha}","formal_verification":"{model}","obligation_count":{},"precondition_failure_exit":78,"proven_properties":[{}],"static_checks_performed":["typed IR structure","total direct order and parameter/literal comparisons","nonempty admitted domain","exact integral clipped-box vertices","checked i128 affine coefficient and endpoint operations","every intermediate integer width","affine comparison extrema"],"assumptions":["closed checked typed IR; exact affine extrema over integral vertices, not sampling or enumeration for relational obligations","precondition gate at native callee entry rejects excluded inputs","compiler lowering and native backend trusted, not independently proven"],"unsupported":["multiple or arbitrary relational constraints, nonlinear variable products, division/remainder, calls, branches or arbitrary preconditions in affine proofs","SMT, proof of generated machine code or compiler correctness","live database, concurrency or external effects"]}}
"#,
                ir.proofs.len(),
                proof_rows.join(",")
            )
        } else if affine_proofs {
            let model = if ir.proofs.iter().any(|p| p.affine.is_none()) {
                "mixed_finite_affine_typed_ir"
            } else {
                "affine_interval_typed_ir"
            };
            format!(
                r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","proof_evidence_sha256":"{proof_sha}","formal_verification":"{model}","obligation_count":{},"precondition_failure_exit":78,"proven_properties":[{}],"static_checks_performed":["typed IR structure","total parameter/literal interval bounds","nonempty admitted box","checked i128 affine coefficient and endpoint operations","every intermediate integer width","affine comparison extrema"],"assumptions":["closed checked typed IR; exact integer box reasoning, not sampling or enumeration for affine obligations","precondition gate at native callee entry rejects excluded inputs","compiler lowering and native backend trusted, not independently proven"],"unsupported":["nonlinear variable products, division/remainder, calls, branches or arbitrary preconditions in affine proofs","SMT, proof of generated machine code or compiler correctness","live database, concurrency or external effects"]}}
"#,
                ir.proofs.len(),
                proof_rows.join(",")
            )
        } else if conditional_proofs {
            let admitted = ir.proofs.iter().map(|p| p.admitted).sum::<usize>();
            let excluded = ir.proofs.iter().map(|p| p.excluded).sum::<usize>();
            let pre_visits = ir
                .proofs
                .iter()
                .map(|p| p.requires_evaluated_nodes)
                .sum::<usize>();
            format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"source_sha256\": \"{source_hash}\",\n  \"proof_evidence_sha256\": \"{proof_sha}\",\n  \"formal_verification\": \"finite_exhaustive_typed_ir\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"name_resolution\", \"concrete_type_checking\", \"ownership_availability_check\", \"effect_analysis\", \"capability_manifest_check\", \"finite_model_structure_and_domain_check\", \"exhaustive_total_preconditions_and_conditional_postconditions\"],\n  \"obligation_count\": {},\n  \"total_valuations\": {valuations},\n  \"total_admitted\": {admitted},\n  \"total_excluded\": {excluded},\n  \"total_requires_evaluated_nodes\": {pre_visits},\n  \"total_evaluated_nodes\": {visits},\n  \"precondition_failure_exit\": 78,\n  \"proven_properties\": [{}],\n  \"assumptions\": [\"closed typed IR semantics, primitive checked integer and Boolean operations\", \"every finite parameter value checked for total precondition; body and postcondition proved for nonempty admitted set\", \"native callee entry gate rejects excluded input before body; caller argument evaluation may have occurred\", \"compiler lowering and native backend remain trusted, not independently proven\"],\n  \"runtime_checks\": [\"mandatory checked precondition at callee entry; fatal exit78 on false\", \"fixed-width checked arithmetic and conversions\", \"division by zero\", \"seccomp startup success\"],\n  \"unsupported\": [\"SMT and proof certificates\", \"general contracts, loops, effects, memory and concurrency proofs\", \"proof of generated machine code or compiler correctness\"]\n}}\n",ir.proofs.len(),proof_rows.join(", "))
        } else {
            format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"source_sha256\": \"{source_hash}\",\n  \"proof_evidence_sha256\": \"{proof_sha}\",\n  \"formal_verification\": \"finite_exhaustive_typed_ir\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"name_resolution\", \"concrete_type_checking\", \"ownership_availability_check\", \"effect_analysis\", \"capability_manifest_check\", \"finite_model_structure_and_domain_check\", \"exhaustive_finite_postconditions\"],\n  \"obligation_count\": {},\n  \"total_valuations\": {valuations},\n  \"total_evaluated_nodes\": {visits},\n  \"proven_properties\": [{}],\n  \"assumptions\": [\"closed typed IR semantics, primitive checked integer and Boolean operations\", \"all finite parameter values enumerated, including endpoints; no preconditions\", \"compiler lowering and native backend remain trusted, not independently proven\"],\n  \"runtime_checks\": [\"fixed-width checked arithmetic and conversions\", \"division by zero\", \"seccomp startup success\"],\n  \"unsupported\": [\"SMT and proof certificates\", \"general contracts, loops, effects, memory and concurrency proofs\", \"proof of generated machine code or compiler correctness\"]\n}}\n",ir.proofs.len(),proof_rows.join(", "))
        }
    } else if site {
        let budget = connection_budget.unwrap();
        format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"capability_manifest_check\", \"unconditional_literal_site_entry_check\", \"exact_approved_port_and_all_three_asset_name_checks\", \"bounded_regular_UTF8_asset_snapshots\", \"asset_payloads_and_site_manifest_evidence_embedded\", \"literal_connection_budget_1_to_16\"],\n  \"runtime_checks\": [\"stdio descriptor existence\", \"close_range success\", \"loopback socket/bind/listen success\", \"exact listener fd3\", \"seccomp startup success\", \"bounded poll readiness\", \"exact accepted fd4 each connection\", \"4096-byte request ceiling\", \"three exact static GET request-line matches\", \"strict header allowlist and exact local Host\", \"observed trailing bytes rejected\", \"16 read and 32 send attempts per connection\", \"2048-byte response chunks and complete bounded response send\", \"close fd4 before reuse\", \"clear scratch, selected response and reset poll record\", \"accepted connection budget {budget}\"],\n  \"formal_verification\": \"unsupported\",\n  \"proven_properties\": []\n}}\n")
    } else if let Some(budget) = connection_budget {
        format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"capability_manifest_check\", \"unconditional_single_literal_asset_entry_check\", \"exact_approved_port_and_asset_name_check\", \"bounded_regular_UTF8_asset_snapshot_check\", \"asset_payload_and_digest_evidence_embedded\", \"literal_connection_budget_1_to_16\"],\n  \"runtime_checks\": [\"stdio descriptor existence\", \"close_range success\", \"loopback socket/bind/listen success\", \"exact listener fd3\", \"seccomp startup success\", \"bounded poll readiness\", \"exact accepted fd4 each connection\", \"4096-byte request ceiling\", \"strict GET / HTTP/1.1 request and header allowlist\", \"exact local Host and no duplicate headers\", \"observed trailing bytes rejected\", \"16 read and 32 send attempts per connection\", \"2048-byte response chunks and complete bounded response send\", \"close fd4 before reuse\", \"clear scratch and reset poll record\", \"accepted connection budget {budget}\"],\n  \"formal_verification\": \"unsupported\",\n  \"proven_properties\": []\n}}\n")
    } else if asset_name.is_some() {
        format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"capability_manifest_check\", \"unconditional_single_literal_asset_entry_check\", \"exact_approved_port_and_asset_name_check\", \"bounded_regular_UTF8_asset_snapshot_check\", \"asset_payload_and_digest_evidence_embedded\"],\n  \"runtime_checks\": [\"stdio descriptor existence\", \"close_range success\", \"loopback socket/bind/listen success\", \"exact listener fd3\", \"seccomp startup success\", \"bounded poll readiness\", \"exact accepted fd4\", \"4096-byte request ceiling\", \"strict GET / HTTP/1.1 request and header allowlist\", \"exact local Host and no duplicate headers\", \"observed trailing bytes rejected\", \"16 read and 32 send attempts\", \"2048-byte response chunks and complete bounded response send\"],\n  \"formal_verification\": \"unsupported\",\n  \"proven_properties\": []\n}}\n")
    } else if http {
        format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"capability_manifest_check\", \"unconditional_single_literal_http_entry_check\", \"exact_approved_port_and_payload_length_check\"],\n  \"runtime_checks\": [\"stdio descriptor existence\", \"close_range success\", \"loopback socket/bind/listen success\", \"exact listener fd3\", \"seccomp startup success\", \"bounded poll readiness\", \"exact accepted fd4\", \"4096-byte request ceiling\", \"strict GET / HTTP/1.1 request and header allowlist\", \"exact local Host and no duplicate headers\", \"observed trailing bytes rejected\", \"16 read and 16 send attempts\", \"complete bounded response send\"],\n  \"formal_verification\": \"unsupported\",\n  \"proven_properties\": []\n}}\n")
    } else if listener_port.is_some() {
        format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"capability_manifest_check\", \"unconditional_single_literal_listener_entry_check\", \"exact_approved_port_and_payload_length_check\"],\n  \"runtime_checks\": [\"stdio descriptor existence\", \"close_range success\", \"loopback socket/bind/listen success\", \"exact listener fd3\", \"seccomp startup success\", \"bounded poll readiness\", \"exact accepted fd4\", \"complete nonblocking literal send\"],\n  \"formal_verification\": \"unsupported\",\n  \"proven_properties\": []\n}}\n")
    } else {
        format!("{{\n  \"executable_sha256\": \"{sha}\",\n  \"static_checks_performed\": [\"lexer\", \"parser\", \"name_resolution\", \"concrete_type_checking\", \"nominal_identity_check\", \"integer_literal_range_check\", \"finite_aggregate_layout_check\", \"typed_struct_fields_and_construction\", \"typed_enum_variant_construction\", \"exhaustive_enum_match\", \"closed_optional_result_specialization_check\", \"concrete_generic_function_specialization_check\", \"concrete_generic_aggregate_specialization_check\", \"bounded_call_scoped_reference_check\", \"affine_owned_availability_check\", \"bounded_arena_ownership_check\", \"typed_recoverable_effect_check\", \"non_escaping_finalizer_check\", \"bounded_exceptional_resource_cleanup_check\", \"aggregate_frame_size_check\", \"mutable_binding_check\", \"conservative_return_analysis\", \"console_import_check\", \"capability_manifest_check\"],\n  \"runtime_checks\": [\"fixed-width signed and unsigned checked arithmetic\", \"division by zero\", \"checked numeric conversions\", \"invalid enum tag integrity trap\", \"seccomp startup success\"],\n  \"formal_verification\": \"unsupported\",\n  \"proven_properties\": [],\n  \"unsupported\": [\"SMT contracts\", \"ownership and borrow proofs\", \"information flow proofs\"]\n}}\n")
    };
    let verification=if is_arm && proof_sha.is_some(){
        verification.replace("{\n  \"executable_sha256\":","{\n  \"target\": \"linux-aarch64\",\n  \"native_kernel_validation\": \"requires separate real Linux AArch64 acceptance\",\n  \"finite_model_replayed_at_target_admission\": true,\n  \"executable_sha256\":")
    }else{verification};
    let sbom = if is_arm && site {arm64::site_sbom(&sha,&site_rows)} else if is_arm && connection_budget.is_some() {arm64::many_sbom(&sha,asset_name.unwrap(),asset_digest.as_deref().unwrap(),asset_size.unwrap())} else if is_arm && asset_name.is_some() {arm64::asset_sbom(&sha,asset_name.unwrap(),asset_digest.as_deref().unwrap(),asset_size.unwrap())} else if is_arm && ir.listener.as_ref().is_some_and(|l|l.http) {arm64::http_sbom(&sha)} else if is_arm && ir.listener.is_some() { arm64::listener_sbom(&sha) } else if is_arm && ir.gc_pages.is_some(){arm64::sbom(&sha,false,false,false).replace("machine code and console runtime",if ir.gc_layout.is_some(){"machine code, console and typed managed graph runtime"}else{"machine code, console and managed graph runtime"})} else if is_arm && ir.heap_pages.is_some(){arm64::sbom(&sha,false,false,false).replace("machine code and console runtime",if arm_finally {"machine code, console, bounded owned heap, typed exceptions and finally runtime"}else if arm_exceptions {"machine code, console, bounded owned heap and typed exceptions runtime"}else{"machine code, console and bounded owned heap runtime"})} else if is_arm && proof_sha.is_some(){arm64::sbom(&sha,false,false,false).replace("machine code and console runtime","machine code, console and finite precondition guard runtime")} else if is_arm { arm64::sbom(&sha, arm_arena, arm_exceptions, arm_finally) } else { format!("{{\n  \"format\": \"xeo-bootstrap-inventory-v1\",\n  \"executable_sha256\": \"{sha}\",\n  \"components\": [{{\"name\":\"Xeo generated machine code and {profile} runtime\",\"version\":\"0.22.0\"}}],\n  \"dynamically_linked_libraries\": [],\n  \"note\": \"minimal native component inventory, not a full SPDX/CycloneDX package SBOM\"\n}}\n") };
    let asset_provenance = if let Some(site_sha) = site_manifest_sha.as_ref() {
        format!(
            "  \"embedded_site_manifest_sha256\": \"{site_sha}\",\n  \"embedded_assets\": [{}],\n",
            site_rows.join(", ")
        )
    } else if let (Some(name), Some(sha), Some(size)) =
        (asset_name, asset_digest.as_ref(), asset_size)
    {
        format!("  \"embedded_asset\": {{\"name\": \"{name}\", \"sha256\": \"{sha}\", \"bytes\": {size}, \"mime\": \"text/html; charset=utf-8\"}},\n")
    } else {
        String::new()
    };
    let proof_provenance = proof_sha
        .as_ref()
        .map(|p| {
            if affine_proofs {
                format!("  \"contract_proof_evidence_sha256\": \"{p}\",\n")
            } else {
                format!("  \"finite_proof_evidence_sha256\": \"{p}\",\n")
            }
        })
        .unwrap_or_default();
    let provenance = if is_arm && site {arm64::site_provenance(&sha,&source_hash,mode,&raw_hash_json,&canonical_hash_json,&site_rows,site_manifest_sha.as_deref().unwrap(),connection_budget.unwrap())} else if is_arm && connection_budget.is_some() {arm64::many_provenance(&sha,&source_hash,mode,&raw_hash_json,&canonical_hash_json,asset_name.unwrap(),asset_digest.as_deref().unwrap(),asset_size.unwrap(),connection_budget.unwrap())} else if is_arm && asset_name.is_some() {arm64::asset_provenance(&sha,&source_hash,mode,&raw_hash_json,&canonical_hash_json,asset_name.unwrap(),asset_digest.as_deref().unwrap(),asset_size.unwrap())} else if is_arm && ir.gc_pages.is_some(){arm64::gc_provenance(&sha,&source_hash,mode,&raw_hash_json,&canonical_hash_json,ir.gc_pages.unwrap())} else if is_arm && ir.heap_pages.is_some(){arm64::heap_provenance(&sha,&source_hash,mode,&raw_hash_json,&canonical_hash_json,ir.heap_pages.unwrap())} else if is_arm && proof_sha.is_some(){arm64::finite_provenance(&sha,&source_hash,mode,&raw_hash_json,&canonical_hash_json,proof_sha.as_deref().unwrap())} else if is_arm { arm64::provenance(&sha, &source_hash, mode, &raw_hash_json, &canonical_hash_json) } else { format!("{{\n  \"format\": \"xeo-bootstrap-provenance-v1\",\n  \"executable_sha256\": \"{sha}\",\n  \"source_sha256\": \"{source_hash}\",\n  \"manifest_mode\": \"{mode}\",\n  \"manifest_source_sha256\": {raw_hash_json},\n  \"effective_manifest_sha256\": {canonical_hash_json},\n{asset_provenance}{proof_provenance}  \"compiler_version\":\"0.22.0\",\n  \"backend\":\"typed IR to x86_64 assembly, GNU as and GNU ld\",\n  \"signed_attestation\": false\n}}\n") };
    let mut sidecars = vec![
        (".security.json", security),
        (".verification.json", verification),
        (".sbom.json", sbom),
        (".provenance.json", provenance),
    ];
    if let Some(site_sha) = site_manifest_sha.as_ref() {
        sidecars.push((".assets.json",format!("{{\n  \"format\": \"xeo-site-assets-v1\",\n  \"executable_sha256\": \"{sha}\",\n  \"manifest_sha256\": \"{site_sha}\",\n  \"assets\": [{}]\n}}\n",site_rows.join(", "))));
    }
    for (suffix, data) in &sidecars {
        fs::write(stage.0.join(format!("artifact{suffix}")), data).map_err(|e| e.to_string())?
    }
    // Publish only after all code generation, ELF validation, and sidecar
    // writes succeed. The executable is committed last. The reports contain a
    // digest so a partial filesystem rename cannot be mistaken for a match.
    for (suffix, _) in &sidecars {
        fs::rename(
            stage.0.join(format!("artifact{suffix}")),
            append_suffix(&output, suffix),
        )
        .map_err(|e| format!("error[BUILD-001]: report publish failed: {e}"))?
    }
    fs::rename(&exe, &output)
        .map_err(|e| format!("error[BUILD-001]: executable publish failed: {e}"))?;
    let bytes = fs::metadata(&output).map_err(|e| e.to_string())?.len();
    if cmd == "run" {
        // Never execute a stale image after failed compilation.
        let status = Command::new(&output)
            .status()
            .map_err(|e| format!("error[RUN-001]: {e}"))?;
        return Ok(exit_code(status));
    }
    if is_arm {
        println!("Built {} ({} bytes)\n  native static ELF, Linux AArch64 (experimental console subset)\n  SHA-256: {}\n  sandbox: fail-closed startup, {}\n  real Linux AArch64 kernel acceptance required; {}",output.display(),bytes,sha,if ir.listener.as_ref().is_some_and(|l|!l.site_assets.is_empty()) {"bounded static site loopback fd3/fd4, three exact routes, exact close/reset, exit"} else if ir.listener.as_ref().is_some_and(|l|l.connection_budget.is_some()) {"bounded sequential HTML loopback fd3/fd4, exact close/reset, exit"} else if ir.listener.as_ref().is_some_and(|l|l.asset_name.is_some()) {"embedded HTML loopback fd3/fd4, bounded request and response, exit"} else if ir.listener.as_ref().is_some_and(|l|l.http) {"literal HTTP loopback fd3/fd4, bounded request and response, exit"} else if ir.listener.is_some() {"raw loopback fd3/fd4, exact one-shot literal send and exit"} else if ir.gc_pages.is_some() {"bounded nonexec managed graph, authorized stdout only if imported, exit"} else if ir.heap_pages.is_some() {"bounded nonexec owned heap, authorized stdout only if imported, exit"} else if auth {"stdout fd 1 and exit only"} else {"exit only"},if proof_sha.is_some(){"bounded exhaustive finite typed IR verification; no machine-code correctness proof"}else{"formal verification unsupported for this target"});
    } else {
    println!("Built {} ({} bytes)\n  native static ELF, Linux x86_64\n  SHA-256: {}\n  sandbox: fail-closed startup, {}\n  formal verification: {}",output.display(),bytes,sha,if connection_budget.is_some(){"loopback HTTP fd3/fd4, bounded sequential connections and close"}else if http{"loopback HTTP fd3/fd4, bounded request and response, exit"}else if listener_port.is_some(){"loopback listener fd3, accepted fd4, fixed literal send and exit"}else if auth{"stdout fd 1 and exit only"}else{"exit only"},if ir.proofs.is_empty(){"no finite postconditions declared; general proof unsupported".to_owned()}else if affine_proofs {format!("{} checked contract(s) verified over typed IR",ir.proofs.len())}else{format!("{} finite postcondition(s) verified over typed IR",ir.proofs.len())});
    }
    Ok(0)
}
// Offline schema artifact publication: validate complete model before staging,
// refuse symlinks/hardlinks/foreign outputs, bind the trio with exact hashes.
// A partial rename cannot be mistaken for a matching verified artifact set.
fn generate_schema_artifacts(
    source: &Path,
    text: &str,
    schema: &xeo_compiler::db::Schema,
    manifest: Option<&crate::policy::ManifestInput>,
) -> Result<i32, String> {
    use std::os::unix::fs::MetadataExt;
    let parent = source.parent().ok_or("invalid source path")?;
    let out = parent.join("build");
    match fs::symlink_metadata(&out) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(
                "error[DB-006]: schema build directory must be a real directory, not a symlink"
                    .into(),
            )
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&out)
            .map_err(|e| format!("error[DB-006]: cannot create schema build directory: {e}"))?,
        Err(e) => {
            return Err(format!(
                "error[DB-006]: cannot inspect schema build directory: {e}"
            ))
        }
    };
    if fs::canonicalize(&out).map_err(|e| e.to_string())? != out {
        return Err("error[DB-006]: unexpected schema output directory identity".into());
    }
    let base = out.join(source.file_stem().ok_or("invalid source stem")?);
    let suffixes = [".schema.sql", ".schema.json", ".database.json"];
    let paths = suffixes.map(|s| append_suffix(&base, s));
    let mut existing = 0;
    for p in &paths {
        if p == source || manifest.is_some_and(|m| p == &m.path) {
            return Err("error[DB-006]: schema output overlaps an input".into());
        }
        match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_file() && m.nlink() == 1 && m.len() <= 4 * 1024 * 1024 => {
                existing += 1
            }
            Ok(_) => return Err(
                "error[DB-006]: schema output must be a regular single-link file within size limit"
                    .into(),
            ),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("error[DB-006]: cannot inspect schema output: {e}")),
        }
    }
    if existing != 0 {
        if existing != 3 {
            return Err("error[DB-006]: incomplete prior schema artifact set; remove or reconcile explicitly".into());
        }
        let old = fs::read_to_string(&paths[2]).map_err(|e| e.to_string())?;
        let ddl_hash = digest(&paths[0])?;
        let schema_hash = digest(&paths[1])?;
        let ddl = fs::read_to_string(&paths[0]).map_err(|e| e.to_string())?;
        let snapshot = fs::read_to_string(&paths[1]).map_err(|e| e.to_string())?;
        if !ddl.starts_with("-- Xeo generated PostgreSQL schema v1;")
            || !(snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v1\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v2\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v3\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v4\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v5\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v6\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v7\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v8\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v9\"")
                || snapshot.starts_with("{\n  \"format\": \"xeo-postgresql-schema-v10\""))
            || !matching_schema_report(&old, &ddl_hash, &schema_hash)
        {
            return Err("error[DB-006]: existing outputs are not a matching generated schema artifact set; refusing overwrite".into());
        }
    }
    let stage = Stage::new(&out).map_err(|e| e.to_string())?;
    let ddl = stage.0.join("schema.sql");
    let snapshot = stage.0.join("schema.json");
    let report = stage.0.join("database.json");
    let source_snapshot = stage.0.join("source.input");
    fs::write(&ddl, schema.ddl()).map_err(|e| e.to_string())?;
    fs::write(&snapshot, schema.snapshot_json()).map_err(|e| e.to_string())?;
    fs::write(&source_snapshot, text.as_bytes()).map_err(|e| e.to_string())?;
    let ddl_hash = digest(&ddl)?;
    let schema_hash = digest(&snapshot)?;
    let source_hash = digest(&source_snapshot)?;
    let manifest_hash = if let Some(m) = manifest {
        let p = stage.0.join("manifest.input");
        fs::write(&p, &m.raw).map_err(|e| e.to_string())?;
        format!("\"{}\"", digest(&p)?)
    } else {
        "null".into()
    };
    let data = make_schema_report(
        env!("CARGO_PKG_VERSION"),
        &source_hash,
        &manifest_hash,
        &ddl_hash,
        &schema_hash,
        schema.models().len(),
        schema.nominals().len(),
    );
    fs::write(&report, data).map_err(|e| e.to_string())?;
    for (from, to) in [&ddl, &snapshot, &report].into_iter().zip(&paths) {
        fs::rename(from, to)
            .map_err(|e| format!("error[DB-006]: schema artifact publish failed: {e}"))?;
    }
    println!("Generated {} PostgreSQL model(s):\n  {}\n  {}\n  {}\n  schema SHA-256: {schema_hash}\nOffline only. No database connected or migration applied.",schema.models().len(),paths[0].display(),paths[1].display(),paths[2].display());
    Ok(0)
}
fn make_schema_report(
    version: &str,
    source_hash: &str,
    manifest_hash: &str,
    ddl_hash: &str,
    schema_hash: &str,
    models: usize,
    nominals: usize,
) -> String {
    format!("{{\n  \"format\": \"xeo-postgresql-artifacts-v1\",\n  \"compiler_version\": \"{version}\",\n  \"database_engine\": \"PostgreSQL\",\n  \"database_schema\": \"public\",\n  \"source_sha256\": \"{source_hash}\",\n  \"manifest_source_sha256\": {manifest_hash},\n  \"ddl_sha256\": \"{ddl_hash}\",\n  \"schema_sha256\": \"{schema_hash}\",\n  \"model_count\": {},\n  \"nominal_type_count\": {},\n  \"database_execution_authorized\": false,\n  \"database_connected\": false,\n  \"migration_applied\": false,\n  \"runtime_database_capabilities\": \"unsupported\",\n  \"limitations\": [\"offline initial schema artifacts only; no migration or execution\", \"mandatory transaction-scoped runtime access is a future requirement, not an implemented driver\", \"nominal identities enforced by schema compiler, not distinct PostgreSQL storage types\", \"database constraints validate stored values; external SQL writers and implicit cast behavior are not covered\", \"not a proof of database invariants or operational safety\"]\n}}\n",models,nominals)
}
// This recognizes the exact generated v1 report grammar. It checks consistency,
// not cryptographic authorship; a trusted, stable build directory is assumed.
fn matching_schema_report(old: &str, ddl_hash: &str, schema_hash: &str) -> bool {
    let lines = old.lines().collect::<Vec<_>>();
    if lines.len() != 17 {
        return false;
    }
    let field = |index: usize, key: &str| -> Option<&str> {
        lines[index]
            .strip_prefix(&format!("  \"{key}\": "))?
            .strip_suffix(',')
    };
    fn quoted(s: &str) -> Option<&str> {
        s.strip_prefix('"')?.strip_suffix('"')
    }
    let digest = |s: &str| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    };
    let Some(version) = field(2, "compiler_version").and_then(quoted) else {
        return false;
    };
    if version.is_empty() || !version.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    let Some(source) = field(5, "source_sha256").and_then(quoted) else {
        return false;
    };
    if !digest(source) {
        return false;
    }
    let Some(manifest) = field(6, "manifest_source_sha256") else {
        return false;
    };
    if manifest != "null" && !quoted(manifest).is_some_and(digest) {
        return false;
    }
    let Some(models) = field(9, "model_count").and_then(|v| v.parse::<usize>().ok()) else {
        return false;
    };
    let Some(nominals) = field(10, "nominal_type_count").and_then(|v| v.parse::<usize>().ok())
    else {
        return false;
    };
    if !(1..=xeo_compiler::db::MAX_TABLES).contains(&models)
        || nominals > xeo_compiler::db::MAX_NOMINALS
    {
        return false;
    }
    old == make_schema_report(
        version,
        source,
        manifest,
        ddl_hash,
        schema_hash,
        models,
        nominals,
    )
}
fn exit_code(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1))
}
fn append_suffix(p: &Path, s: &str) -> PathBuf {
    let mut x = p.as_os_str().to_owned();
    x.push(s);
    PathBuf::from(x)
}
fn tool(cmd: &mut Command, description: &str) -> Result<(), String> {
    let res = cmd
        .output()
        .map_err(|e| format!("error[BUILD-002]: cannot launch {description}: {e}"))?;
    if !res.status.success() {
        Err(format!(
            "error[BUILD-002]: {description} failed: {}",
            String::from_utf8_lossy(&res.stderr)
        ))
    } else {
        Ok(())
    }
}
fn digest(path: &Path) -> Result<String, String> {
    let output = Command::new("sha256sum")
        .arg("--")
        .arg(path)
        .output()
        .map_err(|e| format!("error[BUILD-003]: sha256sum unavailable: {e}"))?;
    let sha = String::from_utf8_lossy(&output.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_owned();
    if !output.status.success() || sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("error[BUILD-003]: SHA-256 failed".into());
    }
    Ok(sha)
}
fn validate_elf(p: &Path) -> Result<(), String> {
    let b = fs::read(p).map_err(|e| e.to_string())?;
    let bad = || {
        "error[BUILD-004]: generated image is not a valid static little-endian x86_64 ELF"
            .to_string()
    };
    if b.len() < 64
        || &b[..7] != b"\x7fELF\x02\x01\x01"
        || u16::from_le_bytes(b[16..18].try_into().unwrap()) != 2
        || u16::from_le_bytes(b[18..20].try_into().unwrap()) != 62
    {
        return Err(bad());
    }
    let offset = u64::from_le_bytes(b[32..40].try_into().unwrap()) as usize;
    let entsize = u16::from_le_bytes(b[54..56].try_into().unwrap()) as usize;
    let count = u16::from_le_bytes(b[56..58].try_into().unwrap()) as usize;
    if entsize != 56
        || count == 0
        || offset
            .checked_add(count.checked_mul(entsize).ok_or_else(bad)?)
            .ok_or_else(bad)?
            > b.len()
    {
        return Err(bad());
    }
    for i in 0..count {
        let n = offset + i * entsize;
        let kind = u32::from_le_bytes(b[n..n + 4].try_into().unwrap());
        let flags = u32::from_le_bytes(b[n + 4..n + 8].try_into().unwrap());
        if kind == 3
            || kind == 2
            || (kind == 0x6474e551 && flags & 1 != 0)
            || (kind == 1 && flags & 3 == 3)
        {
            return Err(bad());
        }
    }
    Ok(())
}
struct Stage(PathBuf);
impl Stage {
    fn new(parent: &Path) -> io::Result<Self> {
        for n in 0..1000 {
            let p = parent.join(format!(".xeo-stage-{}-{n}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "unable to allocate staging directory",
        ))
    }
}
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
