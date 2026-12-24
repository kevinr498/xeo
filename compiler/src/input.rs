//! Closed compiler-owned input boundary. The raw token is a syntactic lexical
//! proof obligation, not a language-level address, byte array, or scalar.
use crate::{
    ast::{self, Expr, ExprKind as E, Stmt, StmtKind as S},
    diag::{Diagnostic, Result},
    ir,
    types::Primitive,
};

pub(crate) const ERRORS: [&str; 7] = [
    "Io",
    "Empty",
    "Malformed",
    "Overflow",
    "TooLong",
    "Trailing",
    "MissingTerminator",
];
pub(crate) fn intrinsic(name: &str) -> Option<&'static str> {
    match name {
        "$input_read" => Some(".Linput_read"),
        "$input_validate" => Some(".Linput_validate"),
        _ => None,
    }
}
fn err(span: ast::Span, msg: &str) -> Diagnostic {
    Diagnostic::new("INPUT-001", msg, span)
}
fn tr(name: &str) -> ast::TypeRef {
    ast::TypeRef {
        name: name.into(),
        span: 0..0,
    }
}
fn call(name: &str, args: Vec<Expr>) -> Expr {
    Expr {
        kind: E::Call(name.into(), args),
        span: 0..0,
    }
}
fn reserved(name: &str, raw: &str, parsed: &str) -> bool {
    matches!(name, "input" | "InputError" | "Untrusted" | "DecimalLine")
        || name == raw
        || name == parsed
}
fn invalid_boundary_name(name: &str) -> bool {
    Primitive::from_name(name).is_some()
        || matches!(
            name,
            "io" | "input"
                | "InputError"
                | "Untrusted"
                | "DecimalLine"
                | "heap"
                | "gc"
                | "net"
                | "web"
                | "db"
                | "Unit"
                | "Result"
                | "Optional"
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
fn expr(e: &Expr, raw: &str, parsed: &str) -> Result<()> {
    match &e.kind{
        E::Int(_)|E::Bool(_)|E::String(_)=>{},
        E::Name(n) if !reserved(n,raw,parsed)=>{},
        E::Call(n,args) if n=="io.println" || Primitive::from_name(n).is_some()=>{for a in args{expr(a,raw,parsed)?;}},
        E::Binary(_,a,b)=>{expr(a,raw,parsed)?;expr(b,raw,parsed)?;},
        E::Unary(_,a)=>expr(a,raw,parsed)?,
        _=>return Err(err(e.span.clone(),"validated input continuation admits only ordinary scalar operations; raw token and Result cannot escape or be constructed"))
    };
    Ok(())
}
fn block(body: &[Stmt], raw: &str, parsed: &str) -> Result<()> {
    for s in body {
        match &s.kind {
            S::Bind {
                name,
                annotation,
                init,
                ..
            } if !reserved(name, raw, parsed)
                && annotation
                    .as_ref()
                    .is_none_or(|t| Primitive::from_name(&t.name).is_some()) =>
            {
                expr(init, raw, parsed)?
            }
            S::Assign {
                name,
                dereference: false,
                value,
                ..
            } if !reserved(name, raw, parsed) => expr(value, raw, parsed)?,
            S::Expr(e) => expr(e, raw, parsed)?,
            S::Return(None) => {}
            S::If { condition, yes, no } => {
                expr(condition, raw, parsed)?;
                block(yes, raw, parsed)?;
                block(no, raw, parsed)?;
            }
            S::While { condition, body } => {
                expr(condition, raw, parsed)?;
                block(body, raw, parsed)?;
            }
            S::Match { value, arms } => {
                expr(value, raw, parsed)?;
                check_arms(arms, raw, parsed)?;
            }
            _ => {
                return Err(err(
                    s.span.clone(),
                    "unsupported continuation, raw-token reuse or reference/owner/exception escape",
                ))
            }
        }
    }
    Ok(())
}
fn check_arms(arms: &[ast::MatchArm], raw: &str, parsed: &str) -> Result<()> {
    for a in arms {
        if a.bindings.iter().any(|(n, _)| reserved(n, raw, parsed)) {
            return Err(err(
                a.span.clone(),
                "input boundary names cannot be rebound",
            ));
        }
        block(&a.body, raw, parsed)?;
    }
    Ok(())
}
fn function(name: &str, result: &str, body: Vec<Stmt>) -> ast::Function {
    ast::Function {
        name: name.into(),
        type_params: vec![],
        args: vec![],
        result: tr(result),
        throws: vec![],
        requires: None,
        ensures: None,
        body,
        span: 0..0,
    }
}

pub(crate) fn check(mut p: ast::Program, approved: bool) -> Result<ir::Program> {
    if !approved {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.input requires explicit [input.stdin] format = \"uint64-decimal-line-v1\"",
            0..0,
        ));
    }
    if p.html_text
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
            .any(|g| g.name != "Untrusted<DecimalLine>" && g.name != "Result<UInt64,InputError>")
    {
        return Err(err(0..0,"stdin input profile requires one plain main; no user types/functions, other generics, heap, GC or listeners"));
    }
    let f = &mut p.functions[0];
    if f.name != "main"
        || !f.args.is_empty()
        || f.result.name != "Unit"
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
        || f.body.len() < 3
    {
        return Err(err(f.span.clone(),"stdin input requires read, consuming validation and direct exhaustive match prefix in plain main"));
    }
    let S::Bind {
        name: raw,
        mutable: false,
        annotation: Some(ty),
        init,
    } = &f.body[0].kind
    else {
        return Err(err(
            f.body[0].span.clone(),
            "first statement must bind immutable Untrusted<DecimalLine> token",
        ));
    };
    if ty.name != "Untrusted<DecimalLine>"
        || !matches!(&init.kind,E::Call(n,args) if n=="input.readDecimal"&&args.is_empty())
        || invalid_boundary_name(raw)
    {
        return Err(err(
            f.body[0].span.clone(),
            "first statement must be exact input.readDecimal() token binding",
        ));
    }
    let raw = raw.clone();
    let S::Bind {
        name: parsed,
        mutable: false,
        annotation,
        init,
    } = &f.body[1].kind
    else {
        return Err(err(
            f.body[1].span.clone(),
            "second statement must bind immutable validation result",
        ));
    };
    if invalid_boundary_name(parsed)
        || reserved(parsed, &raw, "")
        || annotation
            .as_ref()
            .is_some_and(|t| t.name != "Result<UInt64,InputError>")
        || !matches!(&init.kind,E::Call(n,args) if n=="input.validateUInt64"&&args.len()==1&&matches!(&args[0].kind,E::Name(v) if v==&raw))
    {
        return Err(err(
            f.body[1].span.clone(),
            "second statement must consume the exact token once with input.validateUInt64",
        ));
    }
    let parsed = parsed.clone();
    let S::Match { value, arms } = &f.body[2].kind else {
        return Err(err(
            f.body[2].span.clone(),
            "third statement must directly match the typed validation Result",
        ));
    };
    if !matches!(&value.kind,E::Name(n) if n==&parsed) {
        return Err(err(value.span.clone(), "match the exact validation result"));
    }
    check_arms(arms, &raw, &parsed)?;
    block(&f.body[3..], &raw, &parsed)?;
    // Remove the source-only token before ordinary semantic analysis. The only
    // authorized path to the validated value is this sealed two-call sequence.
    f.body[0].kind = S::Expr(call("$input_read", vec![]));
    f.body[1].kind = S::Bind {
        name: parsed,
        mutable: false,
        annotation: Some(tr("Result<UInt64,InputError>")),
        init: call("$input_validate", vec![]),
    };
    p.generic_instances = vec![ast::GenericInstance {
        name: "Result<UInt64,InputError>".into(),
        base: "Result".into(),
        args: vec![tr("UInt64"), tr("InputError")],
        span: 0..0,
    }];
    p.enums = vec![ast::EnumDecl {
        name: "InputError".into(),
        type_params: vec![],
        variants: ERRORS
            .iter()
            .map(|n| ast::VariantDecl {
                name: (*n).into(),
                fields: vec![],
                span: 0..0,
            })
            .collect(),
        span: 0..0,
    }];
    p.functions.push(function("$input_read", "Unit", vec![]));
    // This typed dummy body is never emitted; the backend binds the unspellable
    // symbol to the sealed native aggregate-return routine.
    p.functions.push(function(
        "$input_validate",
        "Result<UInt64,InputError>",
        vec![Stmt {
            kind: S::Return(Some(Expr {
                kind: E::Construct(
                    "Result<UInt64,InputError>.Ok".into(),
                    vec![ast::FieldInit {
                        name: "value".into(),
                        value: call(
                            "UInt64",
                            vec![Expr {
                                kind: E::Int(0),
                                span: 0..0,
                            }],
                        ),
                        span: 0..0,
                    }],
                ),
                span: 0..0,
            })),
            span: 0..0,
        }],
    ));
    p.input = false;
    let mut result = crate::sema::lower(&p)?;
    result.input_decimal = true;
    Ok(result)
}
