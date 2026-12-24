use std::{
    env,
    ffi::OsString,
    fs, io,
    path::{Path, PathBuf},
    process::{Command, ExitStatus},
};
const HELP:&str=concat!("Xeo ",env!("CARGO_PKG_VERSION")," (experimental Linux x86_64 bootstrap)\n\nUsage:\n  xeo check SOURCE.xeo\n  xeo verify SOURCE.xeo\n  xeo gateway check POLICY\n  xeo gateway plan POLICY --output NEW_DIR (offline only)\n  xeo db generate SCHEMA.xeo\n  xeo db diff OLD.xeo NEW.xeo\n  xeo db plan OLD.xeo NEW.xeo\n  xeo db verify-plan SOURCE.xeo  (offline checked calculation evidence)\n  xeo db migrate|status OLD.xeo NEW.xeo --plan-sha256 HEX --migration-config FILE --ca FILE --secret-file FILE (optional libpq)\n  xeo db run SOURCE.xeo --ca FILE --secret-file FILE [--inputs FILE for input plan]  (optional libpq feature only)\n  xeo build [--release] [--size|--speed] SOURCE.xeo [-o OUTPUT]\n  xeo run SOURCE.xeo\n  xeoc SOURCE.xeo [-o OUTPUT]\n\nDefault output: SOURCE_DIRECTORY/build/SOURCE_STEM.\nSupports console and manifest-approved loopback TCP and restricted HTTP/1.1 static serving.\nOffline typed PostgreSQL schema and queries; experimental optional brokered integer DB assertion, checked Optional handler, exact two-INSERT transaction with optional typed rollback handler, closed serializable native lookup/computation/INSERT scope, or bounded ordered native transaction plans with optional role-bound tenant scope only. No general database app runtime, arbitrary writes, automatic migration execution, production HTTP, TLS web or general filesystem capabilities.\n");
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
#[path = "elf.rs"]
mod elf;
#[path = "gateway.rs"]
mod gateway;
#[path = "gateway_report.rs"]
mod gateway_report;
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
    if !compiler && args.first().is_some_and(|a| a == "gateway") {
        return gateway::execute(&args[1..]);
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
        println!(
            "xeo {} (experimental linux-x86_64)",
            env!("CARGO_PKG_VERSION")
        );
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
    while i < tail.len() {
        match tail[i].to_str() {
            Some("-o" | "--output") => {
                if cmd != "build" || output.is_some() || i + 1 >= tail.len() {
                    return Err("error[CLI-001]: expected one -o OUTPUT on build".into());
                }
                i += 1;
                output = Some(PathBuf::from(&tail[i]));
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
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("error[TARGET-001]: security/backend enforcement for this host is unsupported; only linux-x86_64 is implemented".into());
    }
    let source = crate::policy::canonical_source(&source)?;
    let source_dir = source.parent().ok_or("invalid source path")?;
    let policy_input = crate::policy::discover(source_dir)?;
    let manifest = policy_input.as_ref().map(|x| &x.manifest);
    let text = crate::policy::read_source(&source)?;
    let schema_source = xeo_compiler::db::is_schema_source(&text)
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?;
    if schema_source {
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
        let ir = xeo_compiler::check_with_asset_loader(&text, manifest, |name| {
            crate::policy::read_asset(source_dir, name)
        })
        .map_err(|d| d.render(&source.to_string_lossy(), &text))?;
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
    let (ir, mut asm) = xeo_compiler::assembly_with_asset_loader(&text, manifest, |name| {
        crate::policy::read_asset(source_dir, name)
    })
    .map_err(|d| d.render(&source.to_string_lossy(), &text))?;
    let stem = source.file_stem().ok_or("invalid source file stem")?;
    let output = output.unwrap_or_else(|| source_dir.join("build").join(stem));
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
                None if input.manifest.uint_query_approved() => {
                    input.manifest.canonical_policy_with_uint_query(None, false)
                }
                None if input.manifest.text_query_approved() => {
                    input.manifest.canonical_policy_with_text_query(None, false)
                }
                None if input.manifest.html_text_approved() => input
                    .manifest
                    .canonical_policy_with_html_text(ir.stdout || ir.html_text, ir.html_text),
                None if input.manifest.secret_equal_approved() => input
                    .manifest
                    .canonical_policy_with_secret(ir.stdout, ir.secret_equal),
                None if input.manifest.input_decimal_approved() => input
                    .manifest
                    .canonical_policy_with_input(ir.stdout, ir.input_decimal),
                None if input.manifest.gc_pages_approved().is_some() => input
                    .manifest
                    .canonical_policy_with_gc(ir.stdout, ir.gc_pages),
                None if input.manifest.heap_pages_approved().is_some() => input
                    .manifest
                    .canonical_policy_with_heap(ir.stdout, ir.heap_pages),
                Some(l) if l.uint_query() => {
                    let mut canonical = input
                        .manifest
                        .canonical_policy_with_uint_query(Some(l.port), true);
                    canonical.push_str(&format!(
                        "web.uint_query.handler.name={}\n",
                        l.uint_handler_name().unwrap()
                    ));
                    if let Some(graph) = l.uint_graph_policy() {
                        canonical.push_str(&graph);
                    }
                    canonical
                }
                Some(l) if l.text_query => input
                    .manifest
                    .canonical_policy_with_text_query(Some(l.port), true),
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
            if ir.heap_vec {
                canonical.push_str("memory.heap.vector=bounded-scalar-v1\n");
            }
            if ir.heap_access {
                canonical.push_str("memory.heap.access=copy-peek-whole-replace-v1\n");
            }
            if ir.heap_transfer {
                canonical.push_str("memory.heap.ownership=affine-by-value-functions-v1\n");
            }
            if let Some(layout) = &ir.gc_layout {
                canonical.push_str(&layout.canonical_policy());
            }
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
    let validated = validate_elf(&exe)?;
    if let Some(evidence) = evidence {
        if !validated.contains_readonly(&evidence) {
            return Err("error[BUILD-004]: canonical capability evidence missing from immutable file-backed LOAD".into());
        }
    }
    if let Some(evidence) = asset_evidence {
        let payload = ir.listener.as_ref().unwrap().payload.as_bytes();
        if !validated.contains_readonly(&evidence) || !validated.contains_readonly(payload) {
            return Err("error[BUILD-004]: embedded HTML payload or evidence missing from immutable file-backed LOAD".into());
        }
    }
    if site {
        if site_evidence
            .iter()
            .any(|e| !validated.contains_readonly(e))
            || site_assets
                .iter()
                .any(|a| !validated.contains_readonly(a.payload.as_bytes()))
        {
            return Err("error[BUILD-004]: embedded site payload or manifest evidence missing from immutable file-backed LOAD".into());
        }
    }
    if let Some(evidence) = proof_evidence {
        if !validated.contains_readonly(&evidence) {
            return Err(
                "error[BUILD-004]: finite proof evidence missing from immutable file-backed LOAD"
                    .into(),
            );
        }
    }
    let sha = digest(&exe)?;
    let auth = ir.stdout || ir.html_text;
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
    let text_query = ir.listener.as_ref().is_some_and(|l| l.text_query);
    let uint_query = ir.listener.as_ref().is_some_and(|l| l.uint_query());
    let uint_handler_name = ir.listener.as_ref().and_then(|l| l.uint_handler_name());
    let uint_json = ir.listener.as_ref().is_some_and(|l| l.uint_json);
    let uint_json_pair = ir.listener.as_ref().is_some_and(|l| l.uint_json_pair);
    let uint_graph = ir.listener.as_ref().and_then(|l| l.uint_graph_policy());
    let graph_rows = uint_graph
        .as_ref()
        .map(|g| {
            g.lines()
                .map(|row| format!("\"{row}\""))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let profile = if uint_json_pair {
        "loopback-http-uint64-json-pair-post-handler-v1"
    } else if uint_json {
        "loopback-http-uint64-json-post-handler-v1"
    } else if uint_graph.is_some() {
        "loopback-http-uint64-native-handler-graph-v1"
    } else if uint_query {
        "loopback-http-uint64-native-handler-v1"
    } else if text_query {
        "loopback-http-percent-ascii-text-query-v1"
    } else if site {
        "loopback-http-site-sequential"
    } else if connection_budget.is_some() {
        "loopback-http-asset-sequential"
    } else if asset_name.is_some() {
        "loopback-http-asset-one-shot"
    } else if http {
        "loopback-http-one-shot"
    } else if listener_port.is_some() {
        "loopback-one-shot"
    } else if ir.html_text {
        "console-ascii-html-text-escape-v1"
    } else if ir.secret_equal {
        "console-secret-fixed32-equality-v1"
    } else if ir.input_decimal {
        "console-untrusted-decimal-input-v1"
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
    } else if ir.html_text {
        r#"["read(fd=0, fixed HTML input byte pointer, count=1)", "write(fd=1, fixed HTML output byte pointer, count=1)", "exit"]"#
    } else if ir.secret_equal && auth {
        r#"["read(fd=0, fixed candidate byte pointer, count=1)", "read(fd=3, fixed expected byte pointer, count=1)", "write(fd=1)", "exit"]"#
    } else if ir.secret_equal {
        r#"["read(fd=0, fixed candidate byte pointer, count=1)", "read(fd=3, fixed expected byte pointer, count=1)", "exit"]"#
    } else if ir.input_decimal && auth {
        r#"["read(fd=0, fixed byte pointer, count=1)", "write(fd=1)", "exit"]"#
    } else if ir.input_decimal {
        r#"["read(fd=0, fixed byte pointer, count=1)", "exit"]"#
    } else if auth {
        r#"["write(fd=1)", "exit"]"#
    } else {
        r#"["exit"]"#
    };
    let budget_field = connection_budget
        .map(|n| format!("  \"connection_budget\": {n},\n"))
        .unwrap_or_default();
    let heap_field=manifest.and_then(|m|m.heap_pages_approved()).map(|approved|{let effective=ir.heap_pages.map(|p|p.to_string()).unwrap_or("null".into());let bytes=ir.heap_pages.map(|p|usize::from(p)*4096).unwrap_or(0);let blocks=ir.heap_pages.map(|p|usize::from(p)*4).unwrap_or(0);format!("  \"manifest_heap_pages_approved\": {approved},\n  \"heap_pages_effective\": {effective},\n  \"heap_mapping_bytes\": {bytes},\n  \"heap_live_block_capacity\": {blocks},\n  \"heap_block_bytes\": 1024,\n  \"heap_payload_max_qwords\": 64,\n  \"heap_mapping_executable\": false,\n  \"heap_invalid_handle_exit\": 97,\n  \"heap_exhausted_exit\": 98,\n")}).unwrap_or_default();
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
    let heap_vec_field = if ir.heap_vec {
        "  \"heap_vector_max_capacity\": 61,\n  \"heap_vector_bounds_exit\": 101,\n  \"heap_vector_reallocates\": false,\n"
    } else {
        ""
    };
    let heap_access_field = if ir.heap_access {
        "  \"heap_copy_peek_whole_replace\": true,\n"
    } else {
        ""
    };
    let heap_transfer_field = if ir.heap_transfer {
        "  \"heap_affine_function_transfer\": true,\n"
    } else {
        ""
    };
    let input_field=manifest.filter(|m|m.input_decimal_approved()).map(|_|format!("  \"input_stdin_format_approved\": \"uint64-decimal-line-v1\",\n  \"input_stdin_effective\": {},\n  \"input_stdin_max_read_bytes\": {},\n  \"input_stdin_regular_readonly_current_offset\": {},\n  \"input_internal_integrity_exit\": 102,\n",ir.input_decimal,if ir.input_decimal {22}else{0},ir.input_decimal)).unwrap_or_default();
    let secret_field=manifest.filter(|m|m.secret_equal_approved()).map(|_|format!("  \"secret_compare_format_approved\": \"fixed32-equality-v1\",\n  \"secret_compare_effective\": {},\n  \"secret_compare_max_reads_per_fd\": {},\n  \"secret_compare_nondumpable\": {},\n  \"secret_compare_disclosure\": {},\n  \"secret_internal_integrity_exit\": 103,\n",ir.secret_equal,if ir.secret_equal {33}else{0},ir.secret_equal,if ir.secret_equal {"\"one-equality-bit-or-invalid-input\""}else{"null"})).unwrap_or_default();
    let html_text_field=manifest.filter(|m|m.html_text_approved()).map(|_|format!("  \"html_text_format_approved\": \"printable-ascii-escape-v1\",\n  \"html_text_effective\": {},\n  \"html_text_sink_only\": {},\n  \"html_text_sigpipe_ignored\": {},\n  \"html_text_max_input_bytes\": {},\n  \"html_text_max_read_attempts\": {},\n  \"html_text_max_output_bytes\": {},\n  \"html_text_invalid_input_exit\": 104,\n  \"html_text_internal_integrity_exit\": 105,\n",ir.html_text,ir.html_text,ir.html_text,if ir.html_text {128}else{0},if ir.html_text {129}else{0},if ir.html_text {768}else{0})).unwrap_or_default();
    let query_field=manifest.filter(|m|m.text_query_approved()).map(|_|format!("  \"web_text_query_format_approved\": \"percent-ascii-html-text-v1\",\n  \"web_text_query_effective\": {text_query},\n  \"web_text_query_path\": \"/text\",\n  \"web_text_query_field\": \"value\",\n  \"web_text_query_max_encoded_bytes\": {},\n  \"web_text_query_max_decoded_bytes\": {},\n  \"web_text_query_max_escaped_bytes\": {},\n  \"web_text_query_invalid_request_exit\": 76,\n",if text_query {384}else{0},if text_query {128}else{0},if text_query {768}else{0})).unwrap_or_default();
    let uint_field = if manifest.is_some_and(|m| m.uint_json_pair_approved()) {
        format!("  \"web_uint_query_format_approved\": \"uint64-json-pair-post-v1\",\n  \"web_uint_query_effective\": {uint_query},\n  \"web_uint_query_method\": \"POST\",\n  \"web_uint_query_path\": \"/number\",\n  \"web_uint_query_fields\": [\"left:UInt64\", \"right:UInt64\"],\n  \"web_uint_query_handler\": {},\n  \"web_uint_query_handler_signature\": \"(UInt64,UInt64)->UInt64\",\n  \"web_uint_query_content_type\": \"application/json\",\n  \"web_uint_query_body_min_bytes\": 20,\n  \"web_uint_query_body_max_bytes\": 58,\n  \"web_uint_query_max_total_request_bytes\": 4096,\n  \"web_uint_query_receive_attempts\": 16,\n  \"web_uint_query_invalid_request_exit\": 76,\n  \"web_uint_query_arithmetic_failure_exit\": 70,\n",uint_handler_name.map(|n|format!("\"{n}\"")).unwrap_or("null".into()))
    } else if manifest.is_some_and(|m| m.uint_json_approved()) {
        format!("  \"web_uint_query_format_approved\": \"uint64-json-object-post-v1\",\n  \"web_uint_query_effective\": {uint_query},\n  \"web_uint_query_method\": \"POST\",\n  \"web_uint_query_path\": \"/number\",\n  \"web_uint_query_field\": \"value\",\n  \"web_uint_query_handler\": {},\n  \"web_uint_query_handler_signature\": \"UInt64->UInt64\",\n  \"web_uint_query_content_type\": \"application/json\",\n  \"web_uint_query_body_min_bytes\": 11,\n  \"web_uint_query_body_max_bytes\": 30,\n  \"web_uint_query_max_total_request_bytes\": 4096,\n  \"web_uint_query_receive_attempts\": 16,\n  \"web_uint_query_invalid_request_exit\": 76,\n  \"web_uint_query_arithmetic_failure_exit\": 70,\n",uint_handler_name.map(|n|format!("\"{n}\"")).unwrap_or("null".into()))
    } else if manifest.is_some_and(|m| m.uint_graph_approved()) {
        format!("  \"web_uint_query_format_approved\": \"uint64-decimal-json-graph-v1\",\n  \"web_uint_query_effective\": {uint_query},\n  \"web_uint_query_path\": \"/number\",\n  \"web_uint_query_field\": \"value\",\n  \"web_uint_query_handler\": {},\n  \"web_uint_query_handler_signature\": \"UInt64->UInt64\",\n  \"web_uint_query_graph_evidence\": [{graph_rows}],\n  \"web_uint_query_max_decimal_digits\": {},\n  \"web_uint_query_invalid_request_exit\": 76,\n  \"web_uint_query_arithmetic_failure_exit\": 70,\n",uint_handler_name.map(|n|format!("\"{n}\"")).unwrap_or("null".into()),if uint_query {20}else{0})
    } else {
        manifest.filter(|m|m.uint_query_approved()).map(|_|format!("  \"web_uint_query_format_approved\": \"uint64-decimal-json-v1\",\n  \"web_uint_query_effective\": {uint_query},\n  \"web_uint_query_path\": \"/number\",\n  \"web_uint_query_field\": \"value\",\n  \"web_uint_query_handler\": {},\n  \"web_uint_query_handler_signature\": \"UInt64->UInt64\",\n  \"web_uint_query_max_decimal_digits\": {},\n  \"web_uint_query_max_handler_frame_qwords\": 256,\n  \"web_uint_query_max_handler_ir_nodes\": 512,\n  \"web_uint_query_invalid_request_exit\": 76,\n  \"web_uint_query_arithmetic_failure_exit\": 70,\n",uint_handler_name.map(|n|format!("\"{n}\"")).unwrap_or("null".into()),if uint_query {20}else{0})).unwrap_or_default()
    };
    let network_limit = if uint_json_pair {
        "One localhost POST /number with exact ordered distinct left and right UInt64 JSON fields, strict unique Host/Content-Type/Content-Length, complete declared body and two canonical checked decimal values before actual native two-argument leaf handler; same bounded transport; no arbitrary JSON/HTTP, proxy/smuggling/authentication/TLS or hard wallclock guarantee"
    } else if uint_json {
        "One localhost POST /number exact JSON object with canonical UInt64 value, strict unique Host/Content-Type/Content-Length, one header parse and complete declared body before checked native leaf handler, 4096 total bytes and 16 total receives, observed extra bytes rejected; no general JSON/HTTP, proxy/smuggling/authentication/TLS or hard wallclock guarantee"
    } else if uint_graph.is_some() {
        "One localhost canonical UInt64 GET; fully validated before bounded acyclic compiler-checked scalar native handler graph; same checked arithmetic and exact JSON response, no loops, dynamic dispatch, effects, routing, auth/TLS, general JSON or wallclock guarantee"
    } else if uint_query {
        "One localhost GET /number?value= canonical UInt64 decimal request, full strict HTTP validation before a single ordinary typed native pure function, checked arithmetic trap before response, canonical JSON scalar with exact length; no general handler, calls/loops, routing, authentication, TLS, URL safety, arbitrary JSON schema or hard IO deadline"
    } else if text_query {
        "One exact localhost GET /text?value= request, uppercase percent decoding once, printable ASCII, fixed HTML text-context page, exact bounded Content-Length, existing strict headers and observed trailing-byte check; no body, generic routing, pipelining, authentication, URL safety, general XSS or hard wallclock guarantee"
    } else if ir.html_text {
        "Bounded inherited read-only regular stdin at current offset; complete printable ASCII validation and text-context escaping before output; no general stdout, attribute/URL/JS/CSS/raw HTML sanitization, immutable file or hard IO deadline; transport failure may leave escaped prefix"
    } else if ir.secret_equal {
        "Inherited read-only regular fd0 and fd3 at current offsets; verified nondumpable before input, fixed 32-byte XOR/OR equality for valid inputs, explicit equality bit only; no total constant-time IO, stable-file, secure-erasure, privileged-host confidentiality, password or authentication guarantee"
    } else if ir.input_decimal {
        "One inherited read-only regular fd0 at current offset, bounded decimal validation, no raw input exposure, no immutable file or hard IO time guarantee"
    } else if ir.gc_layout.is_some() {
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
    let security=format!("{{\n  \"profile\": \"{profile}\",\n  \"target\": \"linux-x86_64\",\n  \"executable_sha256\": \"{sha}\",\n  \"manifest_mode\": \"{mode}\",\n  \"manifest_stdout_approved\": {approved_json},\n  \"manifest_source_sha256\": {raw_hash_json},\n  \"effective_manifest_sha256\": {canonical_hash_json},\n  \"manifest_fingerprint_embedded\": {embedded},\n  \"stdout_authorized\": {auth},\n  \"policy\": \"deny_by_default\",\n  \"manifest_inbound_tcp_approved\": {approved_tcp_json},\n  \"inbound_tcp_ports\": {inbound_ports},\n  \"inbound_bind_address\": {bind_address},\n{budget_field}{heap_field}{heap_transfer_field}{heap_access_field}{heap_vec_field}{gc_field}{gc_typed_field}{input_field}{secret_field}{html_text_field}{query_field}{uint_field}  \"outbound\": [],\n  \"filesystem_read\": [],\n  \"filesystem_write\": [],\n  \"environment_access\": [],\n  \"subprocesses\": false,\n  \"post_startup_syscalls\": {syscall_names},\n  \"enforcement\": \"Linux no_new_privs and seccomp-BPF, architecture check, exact syscall allowlist\",\n  \"startup_failure_exit\": 125,\n  \"startup_memory_policy\": \"linux-x86_64-query-reject-read-implies-exec-v1\",\n  \"elf_validation\": \"elf64-static-wx-v2\",\n  \"canonical_policy_loaded_read_only\": {embedded},\n  \"policy_embedded_in_executable\": true,\n  \"limitations\": [\"Console stdout may be any inherited fd 1 authorized by the launcher\", \"{network_limit}\", \"No separate runtime self-verification of sidecar integrity\", \"Linux-x86_64 only\"]\n}}\n");
    let verification = if let Some(proof_sha) = proof_sha.as_ref() {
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
    } else if uint_json_pair {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","handler":"{}","handler_signature":"(UInt64,UInt64)->UInt64","fields":["left:UInt64","right:UInt64"],"static_checks_performed":["exact JSON pair POST capability and literal endpoint","exact ordered named primitive by-value handler parameters and bounded closed pure scalar native leaf IR"],"runtime_checks":["existing no_new_privs/personality and exact socket/poll/recv/send seccomp","4096 total request bytes and 16 total read attempts; strict headers once","required unique local Host, canonical two-digit 20..58 Content-Length, exact application/json Content-Type","complete exact declared body and observed extra-byte rejection","two distinct exact JSON field names in canonical order with independently checked UInt64 digits and exact final brace","actual two-register ordinary native leaf handler and arithmetic trap70 before response","canonical JSON scalar and exact Content-Length, bounded send and best-effort private buffer clear"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["general JSON/HTTP parser, proxy/smuggling/authentication/TLS or detection of unobserved late bytes","machine-code proof and hard IO deadline"]}}
"#,
            uint_handler_name.unwrap()
        )
    } else if uint_json {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","handler":"{}","handler_signature":"UInt64->UInt64","static_checks_performed":["exact JSON POST capability and literal endpoint","ordinary semantic analysis and bounded closed pure scalar leaf IR"],"runtime_checks":["existing no_new_privs/personality and exact socket/poll/recv/send seccomp","4096 total request bytes and 16 total read attempts; strict header parser once","required unique local Host, canonical two-digit 11..30 Content-Length, exact application/json Content-Type; unknown headers rejected","complete exact declared body, observed extra bytes rejected","one canonical JSON object field value, checked decimal UInt64","actual ordinary checked native leaf function; arithmetic trap70 before response","canonical JSON scalar and exact Content-Length","bounded send and best-effort private buffer clear"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["general JSON/HTTP parser, proxy/smuggling/authentication/TLS guarantees or detection of unobserved late bytes","machine-code proof and hard IO/wallclock deadline"]}}
"#,
            uint_handler_name.unwrap()
        )
    } else if uint_graph.is_some() {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","handler":"{}","handler_signature":"UInt64->UInt64","graph_evidence":[{graph_rows}],"static_checks_performed":["exact graph capability and endpoint","ordinary typed IR and exact scalar call signatures","all syntactic calls reachable and acyclic; no effects or loops","bounded aligned frames, activation depth, temporary stack allowance and expanded syntax work"],"runtime_checks":["unchanged strict localhost HTTP and canonical decimal validation before handler","actual ordinary checked native graph and arithmetic exit70 before response","canonical JSON scalar and exact Content-Length","unchanged bounded transport and exact kernel policy"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["machine code proof, general HTTP/JSON, authentication/TLS, wallclock guarantee"]}}
"#,
            uint_handler_name.unwrap()
        )
    } else if uint_query {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","handler":"{}","handler_signature":"UInt64->UInt64","static_checks_performed":["distinct exact localhost numeric query capability","one unconditional literal endpoint and exact sole ordinary handler identity","ordinary semantic analysis and closed scalar integer/Bool IR whitelist","bounded handler frame and node count","no loops, user calls, effects, references, resources, contracts or exceptions"],"runtime_checks":["existing no_new_privs/personality and exact socket/poll/recv/send seccomp","4096-byte request and 16 receive attempts","unchanged strict headers/Host and observed trailing check before handler","canonical nonempty 1..20 decimal digits and checked UInt64 width, no leading zeros except zero","actual ordinary checked native function and trap70 before response","canonical JSON numeric scalar and exact derived Content-Length","bounded response and 16 partial-progress sends","best-effort clear per-request scratch"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["general handler, arbitrary JSON schema, authentication/TLS or URL safety","machine-code proof and hard IO/wallclock deadline"]}}
"#,
            uint_handler_name.unwrap()
        )
    } else if text_query {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","static_checks_performed":["exact explicit localhost text query capability","one unconditional literal endpoint and value field","closed request contract; no source-visible arbitrary query strings"],"runtime_checks":["existing no_new_privs/personality and exact socket/poll/recv/send seccomp","4096-byte request and 16 receive attempts","exact request line and unchanged strict headers/Host/observed trailing checks","single uppercase percent decoding, raw unreserved ASCII only, 384 encoded and 128 printable ASCII decoded bytes","five exact text-context escapes, complete fixed template and computed Content-Length before response","static restrictive CSP and nosniff headers","bounded response buffer and 16 partial-progress send attempts","best-effort clear per-request buffers before exit"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["general XSS, attribute/URL/JS/CSS/raw HTML or authentication guarantees","general routing, HTTP body or keepalive/pipelining","machine-code proof or hard IO/wallclock deadline"]}}
"#
        )
    } else if ir.html_text {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","static_checks_performed":["exact HTML text capability and explicit stdout grant","one immutable lexical input token erased before closed Unit IR","exact single consuming text-context sink, no ordinary String or general stdout"],"runtime_checks":["regular read-only inherited fd0 and forbidden flags","no_new_privs/personality and fixed SIGPIPE ignore before input, exact full-width BPF input/output byte pointer and count","at most129 reads, valid snapshot0..128 printable ASCII with actual EOF","complete validation then bounded 768-byte escaping before any write","five exact text-context escape substitutions","at most768 one-byte writes, no retry","one-use private state and best-effort buffer clearing"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["general XSS prevention or SafeHtml values, attribute/JS/CSS/URL/raw HTML context","machine-code proof, immutable file or hard IO deadline","transport success or atomic output"]}}
"#
        )
    } else if ir.secret_equal {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","static_checks_performed":["exact secret compare capability","two immutable lexical opaque tokens erased before typed IR","one explicit consuming equality disclosure and exhaustive typed Result match","closed scalar continuation and no secret construction or escape"],"runtime_checks":["regular read-only inherited fd0 and fd3, forbidden flag checks and close_range4+","no_new_privs/personality, SET_DUMPABLE=0 and confirmed GET_DUMPABLE=0 before input, seccomp full-width exact fd/pointer pairs and count","at most 33 read attempts each with actual EOF for valid32 inputs","fixed 32-iteration XOR/OR reduction only for valid inputs","one generic InvalidInput result for invalid input","private single-use state and best-effort buffer/scratch clearing"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["arbitrary information-flow and machine-code proof","constant-time IO or overall runtime, immutable files or independent offsets","secure erase all copies or hostile host confidentiality, authentication, rate limits, password hashing"]}}
"#
        )
    } else if ir.input_decimal {
        format!(
            r#"{{"executable_sha256":"{sha}","source_sha256":"{source_hash}","static_checks_performed":["lexer","parser","exact explicit input capability","immutable lexical raw token with one unconditional consuming validation","raw token erased before ordinary typed IR","closed native input intrinsic and exhaustive Result match","ordinary concrete type checking"],"runtime_checks":["regular read-only inherited fd0 and forbidden flag checks","no_new_privs and personality guard","seccomp full-width fd0 pointer and count equality","at most 22 one-byte read attempts with actual EOF for accepted line","canonical ASCII decimal and checked UInt64 arithmetic","exact initialized Result and InputError tags","private one-use input state and best-effort clearing"],"formal_verification":"unsupported","proven_properties":[],"unsupported":["arbitrary information-flow or native machine-code proof","immutable host input file/current offset or hard IO wallclock bound"]}}
"#
        )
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
    let inventory_version = if uint_json_pair {
        "0.87.0"
    } else if uint_json {
        "0.86.0"
    } else if uint_graph.is_some() {
        "0.85.0"
    } else if uint_query {
        "0.84.0"
    } else if text_query {
        "0.83.0"
    } else if ir.html_text {
        "0.82.0"
    } else if ir.secret_equal {
        "0.81.0"
    } else if ir.input_decimal {
        "0.80.0"
    } else {
        "0.22.0"
    };
    let sbom=format!("{{\n  \"format\": \"xeo-bootstrap-inventory-v1\",\n  \"executable_sha256\": \"{sha}\",\n  \"components\": [{{\"name\":\"Xeo generated machine code and {profile} runtime\",\"version\":\"{inventory_version}\"}}],\n  \"dynamically_linked_libraries\": [],\n  \"note\": \"minimal native component inventory, not a full SPDX/CycloneDX package SBOM\"\n}}\n");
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
    let provenance=format!("{{\n  \"format\": \"xeo-bootstrap-provenance-v1\",\n  \"executable_sha256\": \"{sha}\",\n  \"source_sha256\": \"{source_hash}\",\n  \"manifest_mode\": \"{mode}\",\n  \"manifest_source_sha256\": {raw_hash_json},\n  \"effective_manifest_sha256\": {canonical_hash_json},\n{asset_provenance}{proof_provenance}  \"compiler_version\":\"{inventory_version}\",\n  \"backend\":\"typed IR to x86_64 assembly, GNU as and GNU ld\",\n  \"signed_attestation\": false\n}}\n");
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
    println!("Built {} ({} bytes)\n  native static ELF, Linux x86_64\n  SHA-256: {}\n  sandbox: fail-closed startup, {}\n  formal verification: {}",output.display(),bytes,sha,if connection_budget.is_some(){"loopback HTTP fd3/fd4, bounded sequential connections and close"}else if uint_json_pair{"loopback HTTP fd3/fd4, exact ordered JSON pair POST body, checked native two-argument leaf handler and JSON scalar response"}else if uint_json{"loopback HTTP fd3/fd4, exact JSON POST body, checked native leaf handler and JSON scalar response"}else if uint_query{"loopback HTTP fd3/fd4, canonical numeric query, checked native handler and JSON scalar response"}else if text_query{"loopback HTTP fd3/fd4, bounded fixed text query, escaped response and exit"}else if http{"loopback HTTP fd3/fd4, bounded request and response, exit"}else if listener_port.is_some(){"loopback listener fd3, accepted fd4, fixed literal send and exit"}else if ir.html_text{"bounded inherited regular fd 0 read, exact HTML text escaping fd 1 and exit"}else if ir.secret_equal && auth{"bounded inherited regular fd 0/fd 3 secret equality, stdout fd 1 and exit"}else if ir.secret_equal{"bounded inherited regular fd 0/fd 3 secret equality and exit"}else if ir.input_decimal && auth{"bounded inherited regular fd 0 read, stdout fd 1 and exit"}else if ir.input_decimal{"bounded inherited regular fd 0 read and exit"}else if auth{"stdout fd 1 and exit only"}else{"exit only"},if ir.proofs.is_empty(){"no finite postconditions declared; general proof unsupported".to_owned()}else if affine_proofs {format!("{} checked contract(s) verified over typed IR",ir.proofs.len())}else{format!("{} finite postcondition(s) verified over typed IR",ir.proofs.len())});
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
fn validate_elf(p: &Path) -> Result<elf::ValidatedImage, String> {
    elf::read_and_validate(p)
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
