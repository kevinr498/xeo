//! Closed secret equality boundary. Opaque tokens are compiler-only lexical
//! obligations erased before typed IR, never source-addressable values.
use crate::{
    ast::{self, Expr, ExprKind as E, Stmt, StmtKind as S},
    diag::{Diagnostic, Result},
    ir,
    types::Primitive,
};

pub(crate) fn intrinsic(name: &str) -> Option<&'static str> {
    match name {
        "$secret_candidate" => Some(".Lsecret_candidate"),
        "$secret_expected" => Some(".Lsecret_expected"),
        "$secret_compare" => Some(".Lsecret_compare"),
        _ => None,
    }
}
fn err(span: ast::Span, msg: &str) -> Diagnostic {
    Diagnostic::new("SECRET-001", msg, span)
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
fn reserved(name: &str, names: &[&str]) -> bool {
    matches!(name, "secret" | "SecretInputError" | "Secret" | "Bytes32") || names.contains(&name)
}
fn invalid_boundary_name(name: &str) -> bool {
    Primitive::from_name(name).is_some()
        || matches!(
            name,
            "io" | "input"
                | "secret"
                | "SecretInputError"
                | "Secret"
                | "Bytes32"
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
fn expr(e: &Expr, names: &[&str]) -> Result<()> {
    match &e.kind{
        E::Int(_)|E::Bool(_)|E::String(_)=>{},
        E::Name(n) if !reserved(n,names)=>{},
        E::Call(n,args) if n=="io.println" || Primitive::from_name(n).is_some()=>{for a in args{expr(a,names)?;}},
        E::Binary(_,a,b)=>{expr(a,names)?;expr(b,names)?;},
        E::Unary(_,a)=>expr(a,names)?,
        _=>return Err(err(e.span.clone(),"secret continuation admits only disclosed ordinary scalar operations; secret tokens and Result cannot escape or be constructed"))
    };
    Ok(())
}
fn block(body: &[Stmt], names: &[&str]) -> Result<()> {
    for s in body {
        match &s.kind {
            S::Bind {
                name,
                annotation,
                init,
                ..
            } if !reserved(name, names)
                && annotation
                    .as_ref()
                    .is_none_or(|t| Primitive::from_name(&t.name).is_some()) =>
            {
                expr(init, names)?
            }
            S::Assign {
                name,
                dereference: false,
                value,
                ..
            } if !reserved(name, names) => expr(value, names)?,
            S::Expr(e) => expr(e, names)?,
            S::Return(None) => {}
            S::If { condition, yes, no } => {
                expr(condition, names)?;
                block(yes, names)?;
                block(no, names)?;
            }
            S::While { condition, body } => {
                expr(condition, names)?;
                block(body, names)?;
            }
            S::Match { value, arms } => {
                expr(value, names)?;
                check_arms(arms, names)?;
            }
            _ => return Err(err(
                s.span.clone(),
                "unsupported continuation, secret-token reuse or reference/owner/exception escape",
            )),
        }
    }
    Ok(())
}
fn check_arms(arms: &[ast::MatchArm], names: &[&str]) -> Result<()> {
    for a in arms {
        if a.bindings.iter().any(|(n, _)| reserved(n, names)) {
            return Err(err(
                a.span.clone(),
                "secret boundary names cannot be rebound",
            ));
        }
        block(&a.body, names)?;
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

fn secret_binding(s: &Stmt, op: &str) -> Result<String> {
    let S::Bind {
        name,
        mutable: false,
        annotation: Some(ty),
        init,
    } = &s.kind
    else {
        return Err(err(
            s.span.clone(),
            "secret read requires immutable explicit Secret<Bytes32> binding",
        ));
    };
    if invalid_boundary_name(name)
        || ty.name != "Secret<Bytes32>"
        || !matches!(&init.kind,E::Call(n,args) if n==op&&args.is_empty())
    {
        return Err(err(
            s.span.clone(),
            "secret read requires exact operation and explicit Secret<Bytes32> type",
        ));
    }
    Ok(name.clone())
}
pub(crate) fn check(mut p: ast::Program, approved: bool) -> Result<ir::Program> {
    if !approved {
        return Err(Diagnostic::new(
            "SEC-005",
            "import std.secret requires explicit [secret.compare] format = \"fixed32-equality-v1\"",
            0..0,
        ));
    }
    if p.html_text
        || p.input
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
            .any(|g| g.name != "Secret<Bytes32>" && g.name != "Result<Bool,SecretInputError>")
    {
        return Err(err(0..0,"secret equality is an isolated main-only profile; no input, heap, GC, listeners, user types or other generics/functions"));
    }
    let f = &mut p.functions[0];
    if f.name != "main"
        || !f.args.is_empty()
        || f.result.name != "Unit"
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.requires.is_some()
        || f.ensures.is_some()
        || f.body.len() < 4
    {
        return Err(err(f.span.clone(),"secret profile requires two immutable reads, one explicit disclosure and direct Result match"));
    }
    let candidate = secret_binding(&f.body[0], "secret.readCandidate")?;
    let expected = secret_binding(&f.body[1], "secret.readExpected")?;
    if candidate == expected {
        return Err(err(
            f.body[1].span.clone(),
            "secret tokens must have distinct names",
        ));
    }
    let S::Bind {
        name: comparison,
        mutable: false,
        annotation,
        init,
    } = &f.body[2].kind
    else {
        return Err(err(
            f.body[2].span.clone(),
            "disclosed equality must bind immutable Result",
        ));
    };
    if invalid_boundary_name(comparison)
        || comparison == &candidate
        || comparison == &expected
        || annotation
            .as_ref()
            .is_some_and(|t| t.name != "Result<Bool,SecretInputError>")
        || !matches!(&init.kind,E::Call(n,args) if n=="secret.discloseEqual"&&args.len()==2&&matches!(&args[0].kind,E::Name(v) if v==&candidate)&&matches!(&args[1].kind,E::Name(v) if v==&expected))
    {
        return Err(err(
            f.body[2].span.clone(),
            "discloseEqual must consume exact candidate then expected token once",
        ));
    }
    let comparison = comparison.clone();
    let S::Match { value, arms } = &f.body[3].kind else {
        return Err(err(
            f.body[3].span.clone(),
            "fourth statement must directly match disclosed equality Result",
        ));
    };
    if !matches!(&value.kind,E::Name(n) if n==&comparison) {
        return Err(err(
            value.span.clone(),
            "match the exact disclosed equality result",
        ));
    }
    let names = [candidate.as_str(), expected.as_str(), comparison.as_str()];
    check_arms(arms, &names)?;
    block(&f.body[4..], &names)?;
    f.body[0].kind = S::Expr(call("$secret_candidate", vec![]));
    f.body[1].kind = S::Expr(call("$secret_expected", vec![]));
    f.body[2].kind = S::Bind {
        name: comparison,
        mutable: false,
        annotation: Some(tr("Result<Bool,SecretInputError>")),
        init: call("$secret_compare", vec![]),
    };
    p.generic_instances = vec![ast::GenericInstance {
        name: "Result<Bool,SecretInputError>".into(),
        base: "Result".into(),
        args: vec![tr("Bool"), tr("SecretInputError")],
        span: 0..0,
    }];
    p.enums = vec![ast::EnumDecl {
        name: "SecretInputError".into(),
        type_params: vec![],
        variants: vec![ast::VariantDecl {
            name: "InvalidInput".into(),
            fields: vec![],
            span: 0..0,
        }],
        span: 0..0,
    }];
    p.functions
        .push(function("$secret_candidate", "Unit", vec![]));
    p.functions
        .push(function("$secret_expected", "Unit", vec![]));
    // Ordinary checked aggregate signature; private native intrinsic replaces this stub.
    p.functions.push(function(
        "$secret_compare",
        "Result<Bool,SecretInputError>",
        vec![Stmt {
            kind: S::Return(Some(Expr {
                kind: E::Construct(
                    "Result<Bool,SecretInputError>.Ok".into(),
                    vec![ast::FieldInit {
                        name: "value".into(),
                        value: Expr {
                            kind: E::Bool(false),
                            span: 0..0,
                        },
                        span: 0..0,
                    }],
                ),
                span: 0..0,
            })),
            span: 0..0,
        }],
    ));
    p.secret = false;
    let mut result = crate::sema::lower(&p)?;
    result.secret_equal = true;
    Ok(result)
}
