pub mod aarch64;
pub mod aarch64_listener;
pub mod aarch64_http;
pub mod aarch64_gc;
pub mod ast;
pub mod codegen;
pub mod db;
pub mod db_child;
pub mod db_mixed_child;
pub mod db_ordered_child;
pub mod db_rollback_child;
pub mod db_staged_child;
pub mod db_write_child;
pub mod diag;
mod gc;
pub mod ir;
mod lexer;
mod listener;
mod listener_codegen;
mod loans;
pub mod manifest;
mod parser;
mod sema;
mod specialize;
pub mod types;
pub mod verifier;

use diag::{Diagnostic, Result};

/// Type-check a closed source unit into typed IR. No external source imports,
/// code-generation plugins, reflection, or native-library linkage are accepted.
pub fn check(source: &str) -> Result<ir::Program> {
    check_with_manifest(source, None)
}
/// The optional manifest is an explicit authorization ceiling. None is the
/// legacy single-source console bootstrap, not a generic unrestricted mode.
pub fn check_with_manifest(
    source: &str,
    manifest: Option<&manifest::Manifest>,
) -> Result<ir::Program> {
    check_with_asset_loader(source, manifest, |_| {
        Err("no compile-time asset loader was provided".into())
    })
}

/// Load only a validated basename selected by an authorized literal web entry.
/// The host supplies the immutable snapshot; no filesystem I/O occurs here.
pub fn check_with_asset_loader(
    source: &str,
    manifest: Option<&manifest::Manifest>,
    loader: impl FnMut(&str) -> std::result::Result<String, String>,
) -> Result<ir::Program> {
    check_with_target_loader(source,manifest,loader,false)
}
/// ARM's closed listener subset rejects unsupported asset forms before
/// the frontend ever invokes the caller's filesystem snapshot callback.
pub fn check_aarch64_with_asset_loader(
    source: &str,
    manifest: Option<&manifest::Manifest>,
    loader: impl FnMut(&str) -> std::result::Result<String, String>,
) -> Result<ir::Program> {
    check_with_target_loader(source,manifest,loader,true)
}
fn check_with_target_loader(
    source: &str,
    manifest: Option<&manifest::Manifest>,
    loader: impl FnMut(&str) -> std::result::Result<String, String>,
    arm_limited: bool,
) -> Result<ir::Program> {
    if source.len() > 256 * 1024 {
        return Err(Diagnostic::new(
            "LEX-004",
            "source exceeds 256 KiB MVP limit",
            0..0,
        ));
    }
    let tokens = lexer::lex(source)?;
    if tokens.len() > 8192 {
        return Err(Diagnostic::new(
            "LEX-004",
            "source exceeds 8192-token MVP limit",
            0..0,
        ));
    }
    if db::schema_tokens(&tokens) {
        return Err(Diagnostic::new(
            "DB-001",
            "schema-only std.db source has no native executable; use xeo db generate or xeo check",
            0..0,
        ));
    }
    let ast = parser::parse(tokens)?;
    for f in &ast.functions {
        if f.requires.is_some() && f.ensures.is_none() {
            return Err(Diagnostic::new(
                "VERIFY-001",
                "finite requires must be followed by ensures",
                f.span.clone(),
            ));
        }
        if f.ensures.is_some()
            && (!f.type_params.is_empty() || f.name == "main" || !f.throws.is_empty())
        {
            return Err(Diagnostic::new(
                "VERIFY-001",
                "finite ensures requires a non-generic, non-throwing, non-entry function",
                f.span.clone(),
            ));
        }
    }
    if ast.gc {
        if ast.stdout && manifest.is_some_and(|m| !m.stdout_approved()) {
            return Err(Diagnostic::new(
                "SEC-005",
                "import std.io requires console.stdout = true in xeo.toml",
                0..0,
            ));
        }
        return gc::check(ast, manifest.and_then(|m| m.gc_pages_approved()));
    }
    if ast.heap && (ast.network || ast.web) {
        return Err(Diagnostic::new(
            "SEC-005",
            "owned heap cannot mix with native listener profiles",
            0..0,
        ));
    }
    let heap = manifest.and_then(|m| m.heap_pages_approved());
    if ast.heap && heap.is_none() {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.heap requires memory.heap.pages in explicit xeo.toml",
            0..0,
        ));
    }
    if ast.network || ast.web {
        return listener::check(&ast, manifest, loader,arm_limited);
    }
    if ast.stdout && manifest.is_some_and(|m| !m.stdout_approved()) {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.io requires console.stdout = true in xeo.toml",
            0..0,
        ));
    }
    sema::lower_with_heap(&specialize::expand(ast)?, heap)
}

/// Produce target machine assembly from the typed, resolved IR. GNU assembler
/// encodes the instructions and GNU ld links the final static ELF.
pub fn assembly(source: &str) -> Result<(ir::Program, String)> {
    assembly_with_manifest(source, None)
}
pub fn assembly_with_manifest(
    source: &str,
    manifest: Option<&manifest::Manifest>,
) -> Result<(ir::Program, String)> {
    assembly_with_asset_loader(source, manifest, |_| {
        Err("no compile-time asset loader was provided".into())
    })
}
pub fn assembly_with_asset_loader(
    source: &str,
    manifest: Option<&manifest::Manifest>,
    loader: impl FnMut(&str) -> std::result::Result<String, String>,
) -> Result<(ir::Program, String)> {
    let ir = check_with_asset_loader(source, manifest, loader)?;
    let text = codegen::generate(&ir);
    Ok((ir, text))
}

/// The initial asset profile intentionally admits one immediate-directory file.
pub const MAX_ASSET_BYTES: usize = 16 * 1024;
pub fn valid_asset_name(name: &str) -> bool {
    valid_asset_extension(name, ".html")
}
pub fn valid_site_asset_name(name: &str) -> bool {
    [".html", ".css", ".js"]
        .iter()
        .any(|ext| valid_asset_extension(name, ext))
}
pub fn valid_asset_extension(name: &str, extension: &str) -> bool {
    name.len() <= 64
        && name.strip_suffix(extension).is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}
