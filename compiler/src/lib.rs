pub mod ast;
pub mod codegen;
pub mod diag;
pub mod ir;
mod lexer;
mod listener;
mod listener_codegen;
pub mod manifest;
mod parser;
mod sema;
mod specialize;
pub mod types;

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
    let ast = parser::parse(tokens)?;
    if ast.network || ast.web {
        return listener::check(&ast, manifest);
    }
    if ast.stdout && manifest.is_some_and(|m| !m.stdout_approved()) {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.io requires console.stdout = true in xeo.toml",
            0..0,
        ));
    }
    sema::lower(&specialize::expand(ast)?)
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
    let ir = check_with_manifest(source, manifest)?;
    let text = codegen::generate(&ir);
    Ok((ir, text))
}
