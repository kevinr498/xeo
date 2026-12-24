//! Explicit closed HTML text-context sink. No ordinary escaped/safe string
//! exists in this profile: the admitted lexical token is compiler-only.
use crate::{
    ast::{self, Expr, ExprKind as E, StmtKind as S},
    diag::{Diagnostic, Result},
    ir,
    types::Primitive,
};
pub(crate) fn intrinsic(name: &str) -> Option<&'static str> {
    match name {
        "$html_text_read" => Some(".Lhtml_text_read"),
        "$html_text_emit" => Some(".Lhtml_text_emit"),
        _ => None,
    }
}
fn err(span: ast::Span, msg: &str) -> Diagnostic {
    Diagnostic::new("HTML-001", msg, span)
}
fn tr(name: &str) -> ast::TypeRef {
    ast::TypeRef {
        name: name.into(),
        span: 0..0,
    }
}
fn call(name: &str) -> Expr {
    Expr {
        kind: E::Call(name.into(), vec![]),
        span: 0..0,
    }
}
fn intrinsic_stub(name: &str) -> ast::Function {
    ast::Function {
        name: name.into(),
        type_params: vec![],
        args: vec![],
        result: tr("Unit"),
        throws: vec![],
        requires: None,
        ensures: None,
        body: vec![],
        span: 0..0,
    }
}
fn invalid_name(name: &str) -> bool {
    Primitive::from_name(name).is_some()
        || matches!(
            name,
            "html"
                | "HtmlTextAscii"
                | "Untrusted"
                | "io"
                | "input"
                | "secret"
                | "net"
                | "web"
                | "db"
                | "heap"
                | "gc"
                | "Unit"
                | "Optional"
                | "Result"
                | "Owned"
                | "ArenaBox"
                | "HeapBox"
                | "HeapVec"
                | "allocate"
                | "extract"
                | "drop"
                | "own"
                | "take"
                | "unwrap"
                | "any"
                | "Any"
                | "main"
                | "_"
        )
}
pub(crate) fn check(mut p: ast::Program, approved: bool) -> Result<ir::Program> {
    if !approved {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.html requires exact [html.text] format and console.stdout=true",
            0..0,
        ));
    }
    if p.stdout
        || p.input
        || p.secret
        || p.heap
        || p.gc
        || p.network
        || p.web
        || !p.distinct.is_empty()
        || !p.structs.is_empty()
        || !p.enums.is_empty()
        || p.functions.len() != 1
        || p.generic_instances
            .iter()
            .any(|g| g.name != "Untrusted<HtmlTextAscii>")
    {
        return Err(err(0..0,"HTML text sink is an isolated main-only profile, not general stdout, safe HTML values, or other effects"));
    }
    let f = &mut p.functions[0];
    if f.name != "main"
        || !f.args.is_empty()
        || f.result.name != "Unit"
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
        || f.body.len() != 2
    {
        return Err(err(
            f.span.clone(),
            "HTML text output requires exactly one read and one consuming text sink in plain main",
        ));
    }
    let S::Bind {
        name,
        mutable: false,
        annotation: Some(ty),
        init,
    } = &f.body[0].kind
    else {
        return Err(err(
            f.body[0].span.clone(),
            "first statement must bind immutable Untrusted<HtmlTextAscii>",
        ));
    };
    if invalid_name(name)
        || ty.name != "Untrusted<HtmlTextAscii>"
        || !matches!(&init.kind,E::Call(n,a) if n=="html.readText"&&a.is_empty())
    {
        return Err(err(
            f.body[0].span.clone(),
            "first statement must be exact html.readText() lexical token binding",
        ));
    }
    let raw = name.clone();
    if !matches!(&f.body[1].kind,S::Expr(Expr{kind:E::Call(n,args),..}) if n=="html.writeEscapedText"&&args.len()==1&&matches!(&args[0].kind,E::Name(name) if name==&raw))
    {
        return Err(err(
            f.body[1].span.clone(),
            "second statement must be exact html.writeEscapedText consuming the same token once",
        ));
    }
    // Erase opaque source-only token; the only executable path is the two
    // ordered private native calls. Ordinary sema checks their Unit ABI.
    f.body[0].kind = S::Expr(call("$html_text_read"));
    f.body[1].kind = S::Expr(call("$html_text_emit"));
    p.generic_instances.clear();
    p.functions.push(intrinsic_stub("$html_text_read"));
    p.functions.push(intrinsic_stub("$html_text_emit"));
    p.html_text = false;
    let mut ir = crate::sema::lower(&p)?;
    ir.html_text = true;
    Ok(ir)
}
