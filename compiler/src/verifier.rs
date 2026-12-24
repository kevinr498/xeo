//! Exhaustive finite-model postcondition verification over typed IR.
//! This is a bounded proof by enumeration, not sampling or SMT. The compiler
//! and native lowering remain part of the trusted computing base.
use crate::{
    ast::{self, Bin, Unary},
    diag::{Diagnostic, Result},
    ir,
    types::{Integer, Primitive, Type},
};

mod affine;
pub use affine::{AffineEvidence, RelationEvidence, SumRelationEvidence};

pub const MAX_OBLIGATIONS: usize = 32;
pub const MAX_MODEL_NODES: usize = 16_777_216;
#[derive(Debug, Clone)]
pub struct Proof {
    pub function: String,
    pub parameters: Vec<(String, Type)>,
    pub return_type: Type,
    pub valuations: usize,
    pub admitted: usize,
    pub excluded: usize,
    pub has_requires: bool,
    pub requires_evaluated_nodes: usize,
    pub expression_nodes: usize,
    pub evaluated_nodes: usize,
    pub affine: Option<AffineEvidence>,
    /// Exact checked finite postcondition for target rechecking; no runtime evaluation.
    pub finite_postcondition: Option<ir::Expr>,
}
#[derive(Default)]
pub struct Budget {
    obligations: usize,
    nodes: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Bool(bool),
    Int(i128),
}
impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "{b}"),
            Self::Int(n) => write!(f, "{n}"),
        }
    }
}
fn finite(ty: &Type) -> bool {
    matches!(
        ty,
        Type::Primitive(Primitive::Bool)
            | Type::Primitive(Primitive::Integer(Integer { bits: 8, .. }))
    )
}
fn numeric_or_bool(ty: &Type) -> bool {
    matches!(ty, Type::Primitive(Primitive::Bool | Primitive::Integer(_)))
}
fn unsupported(f: &ast::Function, msg: &str) -> Diagnostic {
    Diagnostic::new("VERIFY-001", format!("{}: {msg}", f.name), f.span.clone())
}
pub fn validate_signature(f: &ast::Function, args: &[Type], ret: &Type) -> Result<()> {
    let finite_signature = args.iter().all(finite) && finite(ret);
    let affine_signature = !args.is_empty()
        && args.iter().all(|t| t.integer().is_some())
        && ret.integer().is_some()
        && args
            .iter()
            .all(|t| matches!(t, Type::Primitive(Primitive::Integer(_))))
        && matches!(ret, Type::Primitive(Primitive::Integer(_)));
    if f.args.len() > 2
        || !(finite_signature || affine_signature)
        || f.args.iter().any(|p| p.name == "result")
        || !f.type_params.is_empty()
        || !f.throws.is_empty()
        || f.name == "main"
    {
        return Err(unsupported(f,"ensures requires finite Bool/8-bit signature or 1..2 primitive integer parameters and primitive integer result for affine proof, non-generic, non-throwing, and no parameter named result"));
    }
    Ok(())
}
/// Walk every typed node, including short-circuited branches. Never let an
/// unsupported operation become accepted because a particular path is dead.
fn shape(expr: &ir::Expr, locals: &[Type]) -> std::result::Result<usize, &'static str> {
    use ir::ExprKind as E;
    if !numeric_or_bool(&expr.ty) {
        return Err("only primitive integer and Bool expressions are supported");
    }
    match &expr.kind{
        E::Int(_) if expr.ty.integer().is_some()=>Ok(1),
        E::Bool(_) if expr.ty==Type::BOOL=>Ok(1),
        E::Local(slot) if locals.get(*slot)==Some(&expr.ty)=>Ok(1),
        E::Convert{from,to,value} if value.ty.integer()==Some(*from)&&expr.ty.integer()==Some(*to)=>Ok(1+shape(value,locals)?),
        E::Unary(_,value)=>Ok(1+shape(value,locals)?),
        E::Binary(_,a,b)=>Ok(1+shape(a,locals)?+shape(b,locals)?),
        _=>Err("unsupported operation in finite proof (calls, locals beyond parameters/result, ownership, references, effects and aggregate/nominal values are excluded)"),
    }
}
fn domain(ty: &Type) -> Vec<Value> {
    match ty {
        Type::Primitive(Primitive::Bool) => vec![Value::Bool(false), Value::Bool(true)],
        Type::Primitive(Primitive::Integer(i)) => (i.min()..=i.max()).map(Value::Int).collect(),
        _ => unreachable!("validated finite domain"),
    }
}
fn int(v: Value) -> std::result::Result<i128, &'static str> {
    match v {
        Value::Int(n) => Ok(n),
        _ => Err("typed model expected integer"),
    }
}
fn boolean(v: Value) -> std::result::Result<bool, &'static str> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => Err("typed model expected Bool"),
    }
}
fn checked(i: Integer, v: Option<i128>) -> std::result::Result<Value, &'static str> {
    match v {
        Some(n) if i.contains(n) => Ok(Value::Int(n)),
        _ => Err("checked integer overflow or out-of-range conversion"),
    }
}
fn eval(
    e: &ir::Expr,
    locals: &[Value],
    steps: &mut usize,
) -> std::result::Result<Value, &'static str> {
    use ir::ExprKind as E;
    *steps += 1;
    match &e.kind {
        E::Int(raw) => {
            let i = e.ty.integer().ok_or("typed integer literal has no width")?;
            let n = if i.signed {
                (*raw as i64) as i128
            } else {
                *raw as i128
            };
            checked(i, Some(n))
        }
        E::Bool(b) => Ok(Value::Bool(*b)),
        E::Local(slot) => locals
            .get(*slot)
            .copied()
            .ok_or("invalid local in typed model"),
        E::Convert { to, value, .. } => checked(*to, Some(int(eval(value, locals, steps)?)?)),
        E::Unary(Unary::Not, v) => Ok(Value::Bool(!boolean(eval(v, locals, steps)?)?)),
        E::Unary(Unary::Neg, v) => checked(
            v.ty.integer().ok_or("invalid negation type")?,
            int(eval(v, locals, steps)?)?.checked_neg(),
        ),
        E::Binary(Bin::And, a, b) => {
            let left = boolean(eval(a, locals, steps)?)?;
            if !left {
                Ok(Value::Bool(false))
            } else {
                Ok(Value::Bool(boolean(eval(b, locals, steps)?)?))
            }
        }
        E::Binary(Bin::Or, a, b) => {
            let left = boolean(eval(a, locals, steps)?)?;
            if left {
                Ok(Value::Bool(true))
            } else {
                Ok(Value::Bool(boolean(eval(b, locals, steps)?)?))
            }
        }
        E::Binary(op, a, b) => {
            let lhs = eval(a, locals, steps)?;
            let rhs = eval(b, locals, steps)?;
            match op {
                Bin::Eq => Ok(Value::Bool(lhs == rhs)),
                Bin::Ne => Ok(Value::Bool(lhs != rhs)),
                Bin::Lt => Ok(Value::Bool(int(lhs)? < int(rhs)?)),
                Bin::Le => Ok(Value::Bool(int(lhs)? <= int(rhs)?)),
                Bin::Gt => Ok(Value::Bool(int(lhs)? > int(rhs)?)),
                Bin::Ge => Ok(Value::Bool(int(lhs)? >= int(rhs)?)),
                Bin::Add | Bin::Sub | Bin::Mul | Bin::Div | Bin::Rem => {
                    let i = a.ty.integer().ok_or("invalid arithmetic width")?;
                    let l = int(lhs)?;
                    let r = int(rhs)?;
                    if matches!(op, Bin::Div | Bin::Rem) {
                        if r == 0 {
                            return Err("division or remainder by zero");
                        }
                        if i.signed && l == i.min() && r == -1 {
                            return Err("signed minimum divided or reduced by -1");
                        }
                    }
                    checked(
                        i,
                        match op {
                            Bin::Add => l.checked_add(r),
                            Bin::Sub => l.checked_sub(r),
                            Bin::Mul => l.checked_mul(r),
                            Bin::Div => l.checked_div(r),
                            Bin::Rem => l.checked_rem(r),
                            _ => unreachable!(),
                        },
                    )
                }
                _ => Err("unsupported typed operator"),
            }
        }
        _ => Err("unsupported typed model node"),
    }
}
pub fn verify(
    f: &ast::Function,
    args: &[Type],
    ret: &Type,
    body: &ir::Expr,
    pre: Option<&ir::Expr>,
    post: &ir::Expr,
    budget: &mut Budget,
) -> Result<Proof> {
    validate_signature(f, args, ret)?;
    if !(args.iter().all(finite) && finite(ret)) {
        return affine::verify(f, args, ret, body, pre, post, budget);
    }
    let ctx = FiniteContext {
        name: &f.name,
        parameters: f.args.iter().map(|p| p.name.clone()).collect(),
        span: f.span.clone(),
        pre_span: f.requires.as_ref().map(|e|e.span.clone()),
        post_span: f.ensures.as_ref().map(|e|e.span.clone()),
    };
    verify_finite(&ctx,args,ret,body,pre,post,budget)
}
struct FiniteContext<'a> {
    name: &'a str,
    parameters: Vec<String>,
    span: ast::Span,
    pre_span: Option<ast::Span>,
    post_span: Option<ast::Span>,
}
fn verify_finite(
    ctx: &FiniteContext<'_>,args:&[Type],ret:&Type,body:&ir::Expr,
    pre:Option<&ir::Expr>,post:&ir::Expr,budget:&mut Budget,
)->Result<Proof>{
    let unsupported=|msg:&str|Diagnostic::new("VERIFY-001",format!("{}: {msg}",ctx.name),ctx.span.clone());
    if args.len()>2 || !args.iter().all(finite) || !finite(ret) || ctx.parameters.len()!=args.len()
        || body.ty!=*ret || post.ty!=Type::BOOL || pre.is_some_and(|e|e.ty!=Type::BOOL) {
        return Err(unsupported("invalid finite checked model signature"));
    }
    let mut locals = args.to_vec();
    locals.push(ret.clone());
    let pre_nodes = pre
        .map(|e| shape(e, args))
        .transpose()
        .map_err(|e| unsupported(e))?
        .unwrap_or(0);
    let n = shape(body, args)
        .and_then(|a| shape(post, &locals).map(|b| a + b + pre_nodes))
        .map_err(|e| unsupported(e))?;
    let domains = args.iter().map(domain).collect::<Vec<_>>();
    let valuations = domains.iter().map(Vec::len).product::<usize>();
    let required = valuations.checked_mul(n).ok_or_else(|| {
        Diagnostic::new(
            "VERIFY-003",
            "finite model work budget overflow",
            ctx.span.clone(),
        )
    })?;
    if budget.obligations >= MAX_OBLIGATIONS
        || required > MAX_MODEL_NODES.saturating_sub(budget.nodes)
    {
        return Err(Diagnostic::new("VERIFY-003",format!("finite model proof budget exhausted (max {MAX_OBLIGATIONS} obligations and {MAX_MODEL_NODES} worst-case evaluated IR nodes)"),ctx.span.clone()));
    }
    budget.obligations += 1;
    budget.nodes += required;
    let mut evaluated = 0;
    let mut admitted = 0;
    let mut pre_steps = 0;
    let mut steps = 0;
    for index in 0..valuations {
        let mut combination = index;
        let mut values = Vec::with_capacity(args.len() + 1);
        for d in domains.iter().rev() {
            values.push(d[combination % d.len()]);
            combination /= d.len();
        }
        values.reverse();
        let input = |values: &[Value]| {
            ctx.parameters
                .iter()
                .zip(values)
                .map(|(p, v)| format!("{p}={v}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        evaluated += 1;
        if let Some(predicate) = pre {
            let before = steps;
            let allowed = eval(predicate, &values, &mut steps)
                .and_then(boolean)
                .map_err(|trap| {
                    Diagnostic::new(
                        "VERIFY-002",
                        format!(
                            "{} counterexample ({}): precondition traps: {trap}",
                            ctx.name,
                            input(&values)
                        ),
                        ctx.pre_span.clone().unwrap_or_else(||ctx.span.clone()),
                    )
                })?;
            pre_steps += steps - before;
            if !allowed {
                continue;
            }
        }
        admitted += 1;
        let result = eval(body, &values, &mut steps).map_err(|trap| {
            Diagnostic::new(
                "VERIFY-002",
                format!(
                    "{} counterexample ({}): body traps: {trap}",
                    ctx.name,
                    input(&values)
                ),
                ctx.span.clone(),
            )
        })?;
        values.push(result);
        let ok = eval(post, &values, &mut steps)
            .and_then(boolean)
            .map_err(|trap| {
                Diagnostic::new(
                    "VERIFY-002",
                    format!(
                        "{} counterexample ({}), result={result}: postcondition traps: {trap}",
                        ctx.name,
                        input(&values)
                    ),
                    ctx.post_span.clone().unwrap_or_else(||ctx.span.clone()),
                )
            })?;
        if !ok {
            return Err(Diagnostic::new(
                "VERIFY-002",
                format!(
                    "{} counterexample ({}), result={result}: postcondition is false",
                    ctx.name,
                    input(&values)
                ),
                ctx.post_span.clone().unwrap_or_else(||ctx.span.clone()),
            ));
        }
    }
    if admitted == 0 {
        return Err(Diagnostic::new(
            "VERIFY-002",
            format!(
                "{}: precondition admits no finite input; vacuous proof rejected",
                ctx.name
            ),
            ctx.pre_span.clone().unwrap_or_else(||ctx.span.clone()),
        ));
    }
    debug_assert_eq!(evaluated, valuations);
    debug_assert!(steps <= required);
    Ok(Proof {
        function: ctx.name.to_owned(),
        parameters: ctx.parameters
            .iter()
            .zip(args)
            .map(|(p, t)| (p.clone(), t.clone()))
            .collect(),
        return_type: ret.clone(),
        valuations: evaluated,
        admitted,
        excluded: evaluated - admitted,
        has_requires: pre.is_some(),
        requires_evaluated_nodes: pre_steps,
        expression_nodes: n,
        evaluated_nodes: steps,
        affine: None,
        finite_postcondition: Some(post.clone()),
    })
}


/// Recheck the exact resolved model from retained target-independent metadata.
/// This is the same bounded model kernel, not a second implementation or a
/// proof of the native machine code. No source AST is reinterpreted.
pub(crate) fn recheck_finite(f:&ir::Function,proof:&Proof,budget:&mut Budget)->Result<()>{
    let bad=||Diagnostic::new("TARGET-002","invalid or unsupported AArch64 finite proof metadata",0..0);
    let [ir::Stmt::Return(Some(body))]=f.body.as_slice() else{return Err(bad())};
    let post=proof.finite_postcondition.as_ref().ok_or_else(bad)?;
    let names=proof.parameters.iter().map(|(n,_)|n.clone()).collect::<Vec<_>>();
    if proof.affine.is_some() || proof.function!=f.name || f.name=="main"
        || !f.throws.is_empty() || f.args.len()>2 || f.locals!=f.args.len() || f.scratch!=0
        || !f.arena_slots.is_empty() || !f.heap_slots.is_empty()
        || proof.return_type!=f.result || proof.has_requires!=f.requires.is_some()
        || proof.parameters.iter().map(|(_,t)|t).ne(f.args.iter())
        || names.iter().any(|n|n=="result"||n.is_empty())
        || names.iter().collect::<std::collections::BTreeSet<_>>().len()!=names.len(){
        return Err(bad());
    }
    let ctx=FiniteContext{name:&f.name,parameters:names,span:0..0,pre_span:None,post_span:None};
    let fresh=verify_finite(&ctx,&f.args,&f.result,body,f.requires.as_ref(),post,budget)?;
    if (fresh.valuations,fresh.admitted,fresh.excluded,fresh.has_requires,fresh.requires_evaluated_nodes,fresh.expression_nodes,fresh.evaluated_nodes)
        !=(proof.valuations,proof.admitted,proof.excluded,proof.has_requires,proof.requires_evaluated_nodes,proof.expression_nodes,proof.evaluated_nodes) {return Err(bad());}
    Ok(())
}
