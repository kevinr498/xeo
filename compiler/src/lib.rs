pub mod ast;
pub mod codegen;
pub mod diag;
pub mod ir;
mod lexer;
mod parser;
mod sema;
mod specialize;
pub mod types;

use diag::{Diagnostic, Result};

/// Type-check a closed source unit into typed IR. No external source imports,
/// code-generation plugins, reflection, or native-library linkage are accepted.
pub fn check(source: &str) -> Result<ir::Program> {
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
    sema::lower(&specialize::expand(ast)?)
}

/// Produce target machine assembly from the typed, resolved IR. GNU assembler
/// encodes the instructions and GNU ld links the final static ELF.
pub fn assembly(source: &str) -> Result<(ir::Program, String)> {
    let ir = check(source)?;
    let text = codegen::generate(&ir);
    Ok((ir, text))
}
